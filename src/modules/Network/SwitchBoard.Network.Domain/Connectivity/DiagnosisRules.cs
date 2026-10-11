using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The diagnosis: what the signals say together. A pure function of the evidence, with no clock and no I/O, so
/// that every diagnosis that was ever made can be made again from what was stored beside it.
/// </summary>
public static class DiagnosisRules
{
    /// <summary>
    /// How long the engine's controller has to have been silent, or the engine without its tunnel, before that
    /// is a reason to recover. Shorter than this is a hiccup.
    /// </summary>
    public static readonly TimeSpan Sustained = TimeSpan.FromSeconds(10);

    /// <summary>The first row that applies decides. The order is the design's, and it matters.</summary>
    public static Diagnosis Decide(Evidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);

        // 1. A person stopped it. It is not a fault, and nothing below is anybody's business.
        if (evidence.Network == NetworkState.Stopped)
        {
            return Diagnosis.Stopped;
        }

        // 2. Started, and the guard is seen not to be in force.
        if (evidence.Network is NetworkState.Sealed or NetworkState.Running && evidence[ProbeKind.GuardEffect].IsDown)
        {
            return Diagnosis.Unguarded;
        }

        // If every probe is failing, the ones that ask nothing of the network included, the fault is in the
        // monitor and not in what it watches. Nothing is diagnosed, least of all an engine that is down.
        if (NothingAnswersAtAll(evidence))
        {
            return Diagnosis.Unclear;
        }

        // 3 and 4 need nothing else: an engine that is gone, silent, or without its tunnel is not holding the
        // traffic, whatever the Internet is doing. A tunnel the owner switched off is not asked about.
        if (evidence[ProbeKind.EngineProcess].IsDown || evidence[ProbeKind.EngineController].IsDownFor(Sustained))
        {
            return Diagnosis.EngineDown;
        }

        // What is known about the tunnel is known from the engine, so it is believed only while the engine
        // answers. A reading from before the engine went silent says nothing about the engine that came back.
        var controller = evidence[ProbeKind.EngineController];
        if (evidence[ProbeKind.EngineTunnel].IsDownFor(Sustained) && (controller.IsSeenUp || !controller.IsAsked))
        {
            return Diagnosis.TunnelDown;
        }

        // 5. Wi-Fi has to associate, the lease has to arrive, the exits have to shake hands again.
        if (evidence.Settling)
        {
            return Diagnosis.Settling;
        }

        // 6 to 8. Faults outside this Mac, where no restart helps.
        if (evidence[ProbeKind.LinkPrimary].IsDown)
        {
            return Diagnosis.OfflineNoLink;
        }

        // 7. Something else answers in place of the Internet. Not while the engine's own test of the direct path
        // is seen up: that test fetched a page whose certificate it trusts, which a sign-in page cannot present,
        // so of two answers that disagree the one with proof is believed.
        if (evidence[ProbeKind.DirectOwn].Reading == SignalReading.Intercepted && !evidence[ProbeKind.DirectEngine].IsSeenUp)
        {
            return Diagnosis.OfflineSignInPage;
        }

        var direct = DirectPath(evidence);
        if (direct == SignalReading.Down)
        {
            return Diagnosis.OfflineNoInternet;
        }

        // 9. The exits in use are dead and another is seen to work. Nothing follows, so nothing more is asked
        // for: an exit that answers is itself the proof that the Internet does.
        if (evidence[ProbeKind.ExitSelected].IsDown && evidence[ProbeKind.ExitAny].IsSeenUp)
        {
            return Diagnosis.ExitDown;
        }

        // SECURITY INVARIANT: from here on a diagnosis can lead to a restart of the engine, so the network outside
        // the tunnel has to have been seen working, and seen since the fault began. Unknown is not enough, and
        // neither is a signal that is still called up while its latest answers fail. Without that, an outage at
        // the provider would restart a healthy engine again and again.
        if (direct == SignalReading.Up)
        {
            // 10. Every exit is dead.
            if (evidence[ProbeKind.ExitSelected].IsDown && evidence[ProbeKind.ExitAny].IsDown)
            {
                return Diagnosis.ExitsStalled;
            }

            // 11. The exits test fine and a program's request still does not come back: the fault is before
            // the exits, in the resolver or the rules. Not while the tunnel itself is in doubt: that is row 4's
            // fault to name, and it is given its ten seconds.
            var tunnel = evidence[ProbeKind.EngineTunnel];
            if (evidence[ProbeKind.ExitSelected].IsSeenUp
                && (tunnel.IsSeenUp || !tunnel.IsAsked)
                && (evidence[ProbeKind.ClientProxy].IsDown || evidence[ProbeKind.ClientTunnel].IsDown))
            {
                return Diagnosis.PathBroken;
            }
        }

        // 12. Everything that is asked is up. A probe that is not asked is left out and does not spoil it.
        return EverythingAskedIsUp(evidence) && evidence.Network is NetworkState.NotAsked or NetworkState.Running
            ? Diagnosis.Online
            : Diagnosis.Unclear;
    }

    /// <summary>
    /// Whether a probe is one of those that are brought in only while something else is failing, to say where
    /// the fault is: the two that ask about the direct path, and the one that asks whether any other exit works.
    /// They qualify a fault. They do not establish that all is well, so "everything that is asked is up" is said
    /// of the others: otherwise one lost answer, which brings them in, would make a working network unclear
    /// until they had answered twice.
    /// </summary>
    public static bool LocatesAFault(ProbeKind kind) => kind is ProbeKind.DirectEngine or ProbeKind.DirectOwn or ProbeKind.ExitAny;

    /// <summary>
    /// Whether every standing probe that is asked is down or failing, the link among them. The link is read from
    /// this Mac's own table and asks nothing of the network or the engine, so when it fails together with
    /// everything else, what failed is the asking. Without a link probe, or with nothing but one, this cannot
    /// be told, and is not claimed.
    /// </summary>
    public static bool NothingAnswersAtAll(Evidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);

        if (!evidence[ProbeKind.LinkPrimary].IsAsked)
        {
            return false;
        }

        var asked = 0;
        foreach (var kind in Evidence.Kinds)
        {
            var signal = evidence[kind];
            if (!signal.IsAsked || LocatesAFault(kind))
            {
                continue;
            }

            if (!signal.IsDown && !signal.Failing)
            {
                return false;
            }

            asked++;
        }

        return asked > 1;
    }

    private static bool EverythingAskedIsUp(Evidence evidence)
    {
        var asked = 0;
        foreach (var kind in Evidence.Kinds)
        {
            var signal = evidence[kind];
            if (!signal.IsAsked || LocatesAFault(kind))
            {
                continue;
            }

            if (!signal.IsUp)
            {
                return false;
            }

            asked++;
        }

        return asked > 0;
    }

    /// <summary>
    /// The network outside the tunnel, from the two probes that ask about it. It is up when either is seen up:
    /// up, with a success for its last answer. It is down when the daemon's own check is down, or when the
    /// engine's own test is down and the daemon's check is not asked. While the engine's test is down and the
    /// daemon's check is still making up its mind, it is unknown: the daemon's check is the one that tells an
    /// outage from an engine whose own connections have all stalled, so it is waited for.
    /// </summary>
    public static SignalReading DirectPath(Evidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);

        var (engine, own) = (evidence[ProbeKind.DirectEngine], evidence[ProbeKind.DirectOwn]);
        if (engine.IsSeenUp || own.IsSeenUp)
        {
            return SignalReading.Up;
        }

        if (!engine.IsAsked && !own.IsAsked)
        {
            return SignalReading.NotAsked;
        }

        return own.IsDown || (engine.IsDown && !own.IsAsked) ? SignalReading.Down : SignalReading.Unknown;
    }

    /// <summary>What a diagnosis calls for. Most call for nothing: they are not faults a restart cures.</summary>
    public static FollowUp Follows(Diagnosis diagnosis) => diagnosis switch
    {
        Diagnosis.Unguarded => FollowUp.RestoreGuard,
        Diagnosis.EngineDown or Diagnosis.TunnelDown => FollowUp.Recovery,
        Diagnosis.ExitsStalled or Diagnosis.PathBroken => FollowUp.SoftResetThenRecovery,
        Diagnosis.Settling or Diagnosis.Unclear => FollowUp.Burst,
        _ => FollowUp.Nothing,
    };
}
