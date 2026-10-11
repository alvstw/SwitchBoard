using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The monitor's memory and its judgement: which probes are due, what their answers come to, when to ask all of
/// them at once, when to hold off counting failures, when to forget what it knew, and what the signals say
/// together. It asks nothing itself and reads no clock: whoever drives it says what time it is, when each probe
/// was asked, and what it answered.
/// </summary>
/// <remarks>
/// It is not safe for use from more than one thread at a time. The monitor drives it from one loop.
/// </remarks>
public sealed class Watch
{
    // The four that ask about the way a program's traffic takes. While one of them is failing, the direct path
    // is asked about too; while none is, it is left alone, so that nothing is sent outside the tunnel for no reason.
    private static readonly ProbeKind[] AlongThePath = [ProbeKind.ExitSelected, ProbeKind.ClientProxy, ProbeKind.ClientTunnel, ProbeKind.EngineDns];

    // The ones whose failing can lead to a restart, once the direct path is seen up. When one of them begins to
    // fail, what was known about the direct path is forgotten and asked again: it has to be seen up since the
    // fault began, and a reading from before it says nothing about it.
    private static readonly ProbeKind[] QualifiedByTheDirectPath = [ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.ClientProxy, ProbeKind.ClientTunnel];

    // Everything that is asked of the engine or through it. An engine that has come back is another engine, and
    // what the one before it answered says nothing about it.
    private static readonly ProbeKind[] ThroughTheEngine =
    [
        ProbeKind.DirectEngine, ProbeKind.EngineTunnel, ProbeKind.EngineDns, ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.ClientProxy, ProbeKind.ClientTunnel,
    ];

    // The ones that are answered on this Mac without waiting for any network: a socket, the broker, the packet
    // filter. A wake or a change of network does not make them slow, so their failures count while the others'
    // are held back. That is what lets an engine that did not survive a sleep be seen at once.
    private static readonly ProbeKind[] AnsweredOnThisMac = [ProbeKind.GuardEffect, ProbeKind.EngineProcess, ProbeKind.EngineController];

    private readonly WatchRules _rules;
    private readonly HashSet<ProbeKind> _available;
    private readonly Dictionary<ProbeKind, Signal> _signals = [];
    private readonly Dictionary<ProbeKind, TimeSpan> _due = [];
    private readonly Dictionary<ProbeKind, TimeSpan> _startsAt = [];
    private readonly Dictionary<ProbeKind, TimeSpan> _askedAt = [];
    private readonly Dictionary<ProbeKind, TimeSpan> _freshFrom = [];
    private readonly HashSet<ProbeKind> _beingAsked = [];
    private readonly HashSet<ProbeKind> _inapplicable = [];

    private TimeSpan _burstFrom = TimeSpan.MinValue;
    private TimeSpan _burstUntil = TimeSpan.MinValue;
    private TimeSpan _settlingUntil = TimeSpan.MinValue;
    private NetworkState _network = NetworkState.NotAsked;

    /// <param name="rules">The numbers.</param>
    /// <param name="available">The probes that exist. Any other kind is never asked.</param>
    /// <param name="startsAfter">
    /// How long after the start each probe is first asked, so that they do not all line up. Nothing is asked
    /// before its time has come.
    /// </param>
    public Watch(WatchRules rules, IEnumerable<ProbeKind> available, Func<ProbeKind, TimeSpan>? startsAfter = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(available);

        _rules = rules;
        _available = [.. available];
        foreach (var kind in Evidence.Kinds)
        {
            _signals[kind] = _available.Contains(kind) ? Signal.Unknown : Signal.NotAsked;
            _startsAt[kind] = startsAfter?.Invoke(kind) ?? TimeSpan.Zero;
            _due[kind] = _startsAt[kind];
        }
    }

    /// <summary>The diagnosis the monitor last came to, or null before its first.</summary>
    public Diagnosis? Diagnosis { get; private set; }

    public bool IsSettling(TimeSpan now) => now < _settlingUntil;

    public bool IsBursting(TimeSpan now) => now < _burstUntil;

    public Signal SignalOf(ProbeKind kind) => _signals[kind];

    /// <summary>
    /// The probes whose time has come, of those that are asked at the moment. One whose answer is still out is
    /// not among them: a probe is not asked again on top of itself.
    /// </summary>
    public IReadOnlyList<ProbeKind> Due(TimeSpan now) => [.. Evidence.Kinds.Where(kind => IsWaitedFor(kind) && _due[kind] <= now)];

    /// <summary>
    /// When the next probe is due, for whoever drives this to sleep until. A probe whose answer is still out is
    /// left out: its answer, not its time, is what is waited for.
    /// </summary>
    public TimeSpan NextDue()
    {
        var waitedFor = Evidence.Kinds.Where(IsWaitedFor).ToList();
        return waitedFor.Count == 0 ? TimeSpan.MaxValue : waitedFor.Min(kind => _due[kind]);
    }

    /// <summary>A probe is being asked now. Its next time is set, sooner in a burst.</summary>
    public void Asked(ProbeKind kind, TimeSpan at)
    {
        _beingAsked.Add(kind);
        _askedAt[kind] = at;
        _due[kind] = at + (IsBursting(at) ? BurstPace(kind) : _rules.SteadyOf(kind));
    }

    /// <summary>
    /// Takes what a probe said into account. An answer nobody is waiting for is not one: the probe was not
    /// asked, or it has answered already.
    /// </summary>
    public void Heard(ProbeKind kind, ProbeReply reply, TimeSpan at)
    {
        if (!_beingAsked.Remove(kind) || !_available.Contains(kind))
        {
            return;
        }

        // A question that was put before the world changed under it says nothing about the world as it is now:
        // before the Mac woke, before the engine came back, before the fault it is asked about began.
        var asked = _askedAt[kind];
        if (_freshFrom.TryGetValue(kind, out var freshFrom) && asked < freshFrom)
        {
            return;
        }

        // Nor does one that was taken out while its answer was on the way.
        if (!IsAsked(kind))
        {
            return;
        }

        if (!reply.Applies)
        {
            _inapplicable.Add(kind);
            _signals[kind] = _signals[kind].Withdraw(at);
            Bring(at);
            return;
        }

        _inapplicable.Remove(kind);
        if (reply.Answer is not { } answer)
        {
            return;
        }

        // What it knew is brought up to date before the answer is added to it, so that an answer never makes an
        // old reading look fresh. Whether failures count is judged by when the question was put.
        var before = _signals[kind].Age(at, _rules.SteadyOf(kind));
        var after = before.Hear(answer, at, settling: IsSettling(asked) && !AnsweredOnThisMac.Contains(kind));
        _signals[kind] = after;

        // The first failure after a success, or after nothing, is reason to look at everything, now.
        if (!before.IsFailing && after.IsFailing)
        {
            StartBurst(at);
            if (QualifiedByTheDirectPath.Contains(kind))
            {
                Forget(ProbeKind.DirectEngine, at);
                Forget(ProbeKind.DirectOwn, at);
            }
        }

        // An engine whose controller begins to answer has just started, as far as this can tell, and a fresh
        // engine's first requests are slow. One that was seen down and is back is another engine.
        if (kind == ProbeKind.EngineController && before.Reading != SignalReading.Up && after.Reading == SignalReading.Up)
        {
            EngineBegan(at, wasSeenDown: before.Reading is SignalReading.Down or SignalReading.Intercepted);
        }

        Bring(at);
    }

    /// <summary>What the broker says the state is. Until there is a broker, nobody says, and it is left out.</summary>
    public void NetworkIs(NetworkState state) => _network = state;

    /// <summary>
    /// Something happened. Every probe is asked at once. When it means that the world changed, the Mac woke, the
    /// network changed, the engine started, or the monitor itself was held up, what was known is forgotten, and
    /// for a while failures are not counted.
    /// </summary>
    public void Triggered(Trigger trigger, TimeSpan at)
    {
        switch (trigger)
        {
            case Trigger.MachineWoke or Trigger.MachineNetworkChanged or Trigger.MonitorStalled:
                foreach (var kind in Evidence.Kinds)
                {
                    Forget(kind, at);
                }

                _settlingUntil = at + _rules.SettlingTime;
                break;

            case Trigger.EngineStarted:
                EngineBegan(at, wasSeenDown: true);
                return;
        }

        StartBurst(at);
    }

    /// <summary>Everything the diagnosis is made from, as it stands at this moment.</summary>
    public Evidence EvidenceAt(TimeSpan now)
    {
        var evidence = Evidence.None.WithNetwork(_network).WhileSettling(IsSettling(now));
        foreach (var kind in Evidence.Kinds)
        {
            var signal = _signals[kind];
            evidence = evidence.With(kind, signal.Reading, signal.FailingFor, signal.IsFailing);
        }

        return evidence;
    }

    /// <summary>
    /// Forgets what has grown old, takes out what is not asked at the moment, and says what the signals come to.
    /// Answers with the change when the diagnosis is not the one it was.
    /// </summary>
    public DiagnosisChange? Conclude(TimeSpan now)
    {
        Bring(now);
        foreach (var kind in Evidence.Kinds)
        {
            _signals[kind] = _signals[kind].Age(now, _rules.SteadyOf(kind));
        }

        var evidence = EvidenceAt(now);
        var diagnosis = DiagnosisRules.Decide(evidence);
        var follows = DiagnosisRules.Follows(diagnosis);

        // A burst is for settling something. It ends as soon as nothing is left to settle, so that one lost
        // answer costs one round of questions and not thirty seconds of them.
        if (IsBursting(now) && !IsSettling(now) && follows != FollowUp.Burst && NothingIsLeftToSettle())
        {
            _burstUntil = now;
        }

        if (diagnosis == Diagnosis)
        {
            return null;
        }

        var change = new DiagnosisChange(Diagnosis, diagnosis, follows, evidence, now);
        Diagnosis = diagnosis;
        if (follows == FollowUp.Burst)
        {
            StartBurst(now);
        }

        return change;
    }

    private void EngineBegan(TimeSpan at, bool wasSeenDown)
    {
        if (wasSeenDown)
        {
            foreach (var kind in ThroughTheEngine)
            {
                Forget(kind, at);
            }
        }

        // An engine that is first heard while the monitor is already holding back, after a wake for one, is
        // covered by that: the wait is not begun again.
        if (wasSeenDown || !IsSettling(at))
        {
            _settlingUntil = at + _rules.SettlingTime;
        }

        StartBurst(at);
    }

    // Starts a probe again from nothing, and has nothing to do with whatever it was asked before this moment.
    private void Forget(ProbeKind kind, TimeSpan at)
    {
        if (!_available.Contains(kind))
        {
            return;
        }

        _signals[kind] = _signals[kind].Forget(at);
        _freshFrom[kind] = at;
        _due[kind] = Min(_due[kind], Soonest(kind, at));
    }

    /// <summary>
    /// Brings in the probes that have come to be asked, at once and from nothing, and takes out the ones that
    /// are no longer asked. One whose question does not apply stays out, and is still asked from time to time,
    /// so that it can say when its question applies again.
    /// </summary>
    private void Bring(TimeSpan at)
    {
        foreach (var kind in Evidence.Kinds)
        {
            if (!IsAsked(kind))
            {
                _signals[kind] = _signals[kind].Withdraw(at);
            }
            else if (_signals[kind].Reading == SignalReading.NotAsked && !_inapplicable.Contains(kind))
            {
                _signals[kind] = _signals[kind].AskAgain(at);
                _freshFrom[kind] = at;
                _due[kind] = Min(_due[kind], Soonest(kind, at));
            }
        }
    }

    private bool IsWaitedFor(ProbeKind kind) => IsAsked(kind) && !_beingAsked.Contains(kind);

    /// <summary>
    /// Whether a probe is asked at the moment. Some are asked only while something else is the matter, so that
    /// nothing is sent, least of all outside the tunnel, for no reason.
    /// </summary>
    private bool IsAsked(ProbeKind kind)
    {
        if (!_available.Contains(kind))
        {
            return false;
        }

        return kind switch
        {
            // Only while something along the path is failing.
            ProbeKind.DirectEngine => SomethingAlongThePathIsFailing(),

            // Only when the engine cannot confirm the direct path: it could not be asked, or it said no.
            ProbeKind.DirectOwn => SomethingAlongThePathIsFailing() && !IsSeenUp(ProbeKind.DirectEngine),

            // Only while the exits in use do not work.
            ProbeKind.ExitAny => _signals[ProbeKind.ExitSelected].Reading is SignalReading.Down or SignalReading.Intercepted,
            _ => true,
        };
    }

    private bool IsSeenUp(ProbeKind kind) => _signals[kind] is { Reading: SignalReading.Up, IsFailing: false };

    private bool SomethingAlongThePathIsFailing() =>
        AlongThePath.Any(kind => _available.Contains(kind) && _signals[kind].IsFailing);

    // Every probe that is asked is up or down for good, with its last answer agreeing, and has said so since the
    // burst began.
    private bool NothingIsLeftToSettle() =>
        Evidence.Kinds.Where(kind => IsAsked(kind) && _signals[kind].Reading != SignalReading.NotAsked).All(kind =>
            _signals[kind] is { Reading: not SignalReading.Unknown, IsFailing: false, HeardAt: { } heard } && heard >= _burstFrom);

    // Every probe at once, and then at the burst's pace.
    private void StartBurst(TimeSpan at)
    {
        if (!IsBursting(at))
        {
            _burstFrom = at;
        }

        _burstUntil = at + _rules.BurstLength;
        foreach (var kind in Evidence.Kinds)
        {
            _due[kind] = Min(_due[kind], Soonest(kind, at));
        }
    }

    // The soonest a probe may be asked from this moment: not before its first time has come, and not sooner
    // after its last question than the burst's pace. However many reasons there are to ask everything at once,
    // no probe is asked faster than that, and three failures in a row are never three answers in one second.
    private TimeSpan Soonest(ProbeKind kind, TimeSpan at) =>
        Max(at, _askedAt.TryGetValue(kind, out var asked) ? asked + BurstPace(kind) : _startsAt[kind]);

    private TimeSpan BurstPace(ProbeKind kind) => Min(_rules.BurstInterval, _rules.SteadyOf(kind));

    private static TimeSpan Min(TimeSpan left, TimeSpan right) => left <= right ? left : right;

    private static TimeSpan Max(TimeSpan left, TimeSpan right) => left >= right ? left : right;
}
