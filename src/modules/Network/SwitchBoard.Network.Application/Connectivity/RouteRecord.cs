using System.Globalization;
using Microsoft.Extensions.Logging;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>
/// Keeps what this Mac's own routes show, in memory, and reads them again when told to. A reading asks the
/// source and the engine once, together, each against a deadline, runs the rules over what they answer, and
/// replaces what was kept whole: whoever asks gets one reading or the next, never a mixture.
/// </summary>
/// <remarks>
/// It is evidence. Nothing is stored, and nothing is done to this Mac, to a route, or to the engine because of
/// it. What it costs: one call into the kernel for the table, a few questions to the system's configuration for
/// the lease and for the router the system resolved, and one question to the engine for its tunnel's device,
/// when a reading is taken, and nothing in between. What it keeps is bounded: the latest survey, the newest
/// changes, and a fixed number of networks.
/// </remarks>
internal sealed class RouteRecord : IRouteRecord
{
    /// <summary>
    /// How long the source may take. It asks only this Mac and answers in milliseconds; a reading that has not
    /// come back by this is given up on, and nothing is told for it. It is far below the time between two
    /// readings, so that one that was given up on is long over, or known to hang, when the next is due.
    /// </summary>
    internal static readonly TimeSpan GivenUpAfter = TimeSpan.FromSeconds(5);

    /// <summary>How long the engine may take to say what its tunnel's device is. An engine that does not has not said.</summary>
    internal static readonly TimeSpan EngineGivenUpAfter = TimeSpan.FromSeconds(5);

    private readonly IRouteSource _source;
    private readonly IRunningSystem _system;
    private readonly IEngineFacts _engine;
    private readonly TimeProvider _time;
    private readonly ILogger<RouteRecord> _logger;
    private readonly Lock _gate = new();

    // What the rest of this keeps is touched by the one reading that is under way, and by no other thread.
    private KnownNetworks _known = KnownNetworks.None;
    private RouteSurvey? _lastTold;
    private RouteNotToldReason? _saidOfTheTable;
    private RouteNotToldReason? _saidOfTheLease;
    private RouteNotToldReason? _saidOfTheRouter;
    private bool _defectSaid;
    private bool _unverifiedSaid;
    private bool _versionDefectSaid;

    // What the source was last asked, for as long as it has not come back. A call into macOS cannot be taken
    // back once it is made, so a source that hangs keeps the one thread it hangs on, and never a second.
    private Task? _stillOut;

    private volatile RouteState _latest;
    private Task<RouteState>? _reading;

    public RouteRecord(IRouteSource source, IRunningSystem system, IEngineFacts engine, TimeProvider time, ILogger<RouteRecord> logger)
    {
        _source = source;
        _system = system;
        _engine = engine;
        _time = time;
        _logger = logger;
        _latest = NothingReadYet(source.VerifiedOn);
    }

    /// <summary>
    /// What there is before the first reading: every check, each not told because nothing was read. It is never
    /// an answer with nothing in it, which would read as nothing found. Nothing was read, so whether it was
    /// read on a version anybody checked is not said either: only which versions the source lists.
    /// </summary>
    internal static RouteState NothingReadYet(VerifiedVersions verifiedOn) => new(
        AsOf: null,
        Verified: null,
        verifiedOn.ToString(),
        RouteSurvey.OfNothing(RouteNotToldReason.NotReadYet, "This Mac's routes have not been read yet. The daemon reads them as it starts and then every 30 seconds."),
        Network: null,
        Changes: []);

    public RouteState Latest => _latest;

    /// <summary>
    /// Reads again and keeps what the rules make of it. One reading is under way at a time: whoever asks while
    /// one is, waits for that one. It does not throw for a source that fails or hangs, and it is done within the
    /// deadlines whatever the source and the engine do.
    /// </summary>
    internal Task<RouteState> RefreshAsync(CancellationToken cancellationToken)
    {
        Task<RouteState> reading;
        lock (_gate)
        {
            if (_reading is null || _reading.IsCompleted)
            {
                // Off the caller's thread from its first line: the source is a call that returns when macOS answers.
                _reading = Task.Run(ReadAsync, CancellationToken.None);
            }

            reading = _reading;
        }

        // Whoever asked may stop waiting. The reading itself goes on to its end, for the next who asks.
        return reading.WaitAsync(cancellationToken);
    }

    private async Task<RouteState> ReadAsync()
    {
        var at = _time.GetUtcNow();

        // The two do not depend on each other, so they are asked together: a slow engine does not hold the
        // table back, and a table that hangs does not keep the engine waiting.
        var asked = AskTheSourceAsync();
        var said = AskTheEngineAsync();
        var reading = await asked;
        var tunnel = await said;

        // SECURITY INVARIANT: the source is asked on every version of macOS, and a reading counts as verified only
        // on a version the source lists. On any other, and when the version cannot be told, the reading is
        // unverified: a finding stands, and nothing is in order. This is decided here, for whatever source
        // there is, and not left to the source to remember.
        var running = RunningVersion();
        var verified = _source.VerifiedOn.Covers(running);
        if (!verified && !_unverifiedSaid)
        {
            _unverifiedSaid = true;
            _logger.LogWarning(
                "{Runs}, and the source of its routes was verified on {VerifiedOn}. Its routes are read all the same, and each reading is unverified: a finding stands, and nothing is counted as in order. This is said once.",
                running is null ? "Which macOS this Mac runs could not be told" : $"This Mac runs macOS {running}",
                _source.VerifiedOn.ToString());
        }

        try
        {
            var (state, changes) = Judge(reading, tunnel, verified, running, at);
            _latest = state;
            _defectSaid = false;
            Say(reading, state.Survey, changes, at);
            return state;
        }
        catch (Exception defect)
        {
            // SECURITY INVARIANT: a defect in judging what was read never leaves an older answer standing as if
            // it were this reading's. Every check says that it could not tell, as of now, and what was kept of
            // the changes stays. Only the kind of failure is written, and once.
            if (!_defectSaid)
            {
                _defectSaid = true;
                _logger.LogError(
                    "What this Mac's routes show could not be judged, in a way that is a defect ({Kind}). Every check says that it cannot tell. This is said once, until a reading is judged again.",
                    defect.GetType().Name);
            }

            var state = new RouteState(
                at,
                verified,
                _source.VerifiedOn.ToString(),
                RouteSurvey.OfNothing(RouteNotToldReason.Failed, "What was read could not be judged, in a way that is a defect in SwitchBoard."),
                Network: null,
                _latest.Changes);
            _latest = state;
            return state;
        }
    }

    // The rules, the changes against what each check last told, and what is remembered afterwards.
    private (RouteState State, IReadOnlyList<RouteChange> Changes) Judge(RouteReading reading, TunnelSaid tunnel, bool verified, MacOSVersion? running, DateTimeOffset at)
    {
        var survey = RouteRules.Survey(reading, tunnel, _known);
        survey = verified ? survey : RouteRules.ReadOnAnUnverifiedVersion(survey, _source.VerifiedOn, running);
        var lastTold = RouteChanges.LastTold(_lastTold, survey);
        var changes = RouteChanges.Between(_lastTold, lastTold, _known, at);

        KnownNetwork? network = null;
        var known = _known;
        if (survey.Gateway is { Network: { } seen } gateway)
        {
            // Remembered after the rules have looked: a network that is seen for the first time is told as that.
            // A gateway whose hardware address was not told now, by the kernel's table or by what the system
            // resolved, is remembered as it was, and no otherwise.
            known = gateway.HardwareAddress is { } hardware ? known.Seeing(seen, hardware, at) : known;
            network = known.Find(seen);
        }

        // SECURITY INVARIANT: what is kept has a cap. The newest changes push the oldest out, and no reading,
        // however much it shows, makes the list longer than that.
        IReadOnlyList<RouteChange> kept = changes.Count == 0
            ? _latest.Changes
            : [.. changes.Concat(_latest.Changes).Take(RouteConsts.MostChanges)];

        _lastTold = lastTold;
        _known = known;
        return (new RouteState(at, verified, _source.VerifiedOn.ToString(), survey, network, kept), changes);
    }

    private async Task<RouteReading> AskTheSourceAsync()
    {
        if (_stillOut is { IsCompleted: false })
        {
            return RouteReading.NotRead(RouteNotToldReason.NoAnswerInTime, "Its last reading has still not come back, so it is not asked again on top of that one.");
        }

        var asked = Task.Run(_source.Read);
        _stillOut = asked;

        // A reading that is given up on may still fail afterwards. Its failure is looked at, so that it is not
        // left for the runtime to find.
        _ = asked.ContinueWith(static late => _ = late.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            // SECURITY INVARIANT: the source has a deadline. One that hangs costs this reading five seconds and
            // the program nothing more: nothing is told for it, and it is never taken for an empty table.
            return await asked.WaitAsync(GivenUpAfter, _time)
                ?? RouteReading.NotRead(RouteNotToldReason.Failed, "Its source answered with nothing, which is a defect in SwitchBoard.");
        }
        catch (TimeoutException)
        {
            return RouteReading.NotRead(RouteNotToldReason.NoAnswerInTime, $"It did not answer within {GivenUpAfter.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)} seconds.");
        }
        catch (Exception defect)
        {
            // The source answers; it does not throw for what it finds. One that throws has a defect, and that
            // must not be taken for an answer about this Mac. Only the kind of failure is written: what it
            // says could hold something that was read.
            _logger.LogError(
                "The source of this Mac's routes failed in a way that is a defect in the source, not an answer ({Kind}).",
                defect.GetType().Name);
            return RouteReading.NotRead(RouteNotToldReason.Failed, "Reading it failed in a way that is a defect in SwitchBoard.");
        }
    }

    // What the engine says of its tunnel. An engine that cannot be asked, does not answer in time, or fails has
    // not said, and the checks that compare with the tunnel then cannot tell: they never take it for off.
    private async Task<TunnelSaid> AskTheEngineAsync()
    {
        // One deadline, on one timer. When it passes the engine is told to stop, and it is given up on in the
        // same moment whether it stops or not: an engine that does not listen holds no reading up.
        using var givenUp = new CancellationTokenSource(EngineGivenUpAfter, _time);
        try
        {
            var facts = await _engine.ReadAsync(givenUp.Token).WaitAsync(givenUp.Token);
            return facts is null ? TunnelSaid.NotSaid : TunnelSaid.From(facts.TunnelEnabled, facts.TunnelDevice);
        }
        catch (Exception)
        {
            return TunnelSaid.NotSaid;
        }
    }

    // What macOS says of itself is asked through a port, and a port that fails has told nothing: the version is
    // then not known, and a version that is not known is not one anybody checked.
    private MacOSVersion? RunningVersion()
    {
        try
        {
            return _system.Version();
        }
        catch (Exception defect)
        {
            if (!_versionDefectSaid)
            {
                _versionDefectSaid = true;
                _logger.LogError(
                    "Which macOS this Mac runs could not be asked, which is a defect ({Kind}). Each reading of its routes is unverified until it can be. This is said once.",
                    defect.GetType().Name);
            }

            return null;
        }
    }

    // SECURITY INVARIANT: no address, no hardware address, and no name of an interface is ever written to a
    // log. The route table is a small map of the network this Mac is on, and a log is kept longer and read by
    // more than the answer is. A line says that something changed, which checks it was, and when; which routes
    // and which gateway is in the answer, for whoever may observe. Every value below is a time, a count, the
    // name of a check, how much its finding matters, or a reason: none of them is something that was read.
    private void Say(RouteReading reading, RouteSurvey survey, IReadOnlyList<RouteChange> changes, DateTimeOffset at)
    {
        _saidOfTheTable = SayOnce("route table", reading.Table.Why, _saidOfTheTable);
        _saidOfTheLease = SayOnce("lease of the primary link", reading.Lease.Why, _saidOfTheLease);
        _saidOfTheRouter = SayOnce("router as the system resolved it", reading.Router.Why, _saidOfTheRouter);

        if (changes.Count == 0)
        {
            return;
        }

        // A warning for what matters now, and for a gateway that changed. What appeared and is only worth
        // knowing, as an honest network leaves it, and what went, are said without one.
        var appeared = changes.Where(change => change.Kind == RouteChangeKind.FindingAppeared).ToList();
        var gateway = changes.Any(change => change.Kind == RouteChangeKind.GatewayChanged);
        var now = appeared.Any(change => survey.Of(change.Check) is RouteFinding { Severity: RouteSeverity.Now });
        _logger.Log(
            now || gateway ? LogLevel.Warning : LogLevel.Information,
            "What this Mac's routes show changed at {At}. Appeared: {Appeared}. Went: {Went}. The gateway's hardware address changed: {GatewayChanged}. GET /v1/network/routes says which routes and which gateway.",
            at.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture),
            Counts(appeared, check => survey.Of(check) is RouteFinding finding ? $", {finding.Severity}" : string.Empty),
            Counts([.. changes.Where(change => change.Kind == RouteChangeKind.FindingWent)], _ => string.Empty),
            gateway ? "yes" : "no");
    }

    // What is wrong with a part of the reading is said once, until it is read again or the reason changes: not
    // every thirty seconds.
    private RouteNotToldReason? SayOnce(string part, RouteNotToldReason? why, RouteNotToldReason? said)
    {
        if (why == said)
        {
            return said;
        }

        if (why is { } reason)
        {
            _logger.LogWarning(
                "This Mac's {Part} was not read: {Reason}. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                part,
                reason.ToString());
        }
        else
        {
            _logger.LogInformation("This Mac's {Part} is read again.", part);
        }

        return why;
    }

    // "AroundTunnel (2, Now), Gateway (1, Now)": the names of the checks, how many, and how much the finding
    // matters, and nothing of what was found.
    private static string Counts(List<RouteChange> changes, Func<RouteCheck, string> also)
    {
        var said = string.Join(
            ", ",
            changes.GroupBy(change => change.Check)
                .OrderBy(group => group.Key)
                .Select(group => string.Create(CultureInfo.InvariantCulture, $"{group.Key} ({group.Count()}{also(group.Key)})")));
        return said.Length > 0 ? said : "nothing";
    }
}
