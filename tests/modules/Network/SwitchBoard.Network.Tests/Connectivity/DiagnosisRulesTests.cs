using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// The diagnosis table, row by row, and then the properties the design asks of it, over every combination of
/// signals that the rows can tell apart.
/// </summary>
public sealed class DiagnosisRulesTests
{
    private static readonly TimeSpan Brief = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan Long = DiagnosisRules.Sustained;

    private const SignalReading NotAsked = SignalReading.NotAsked;
    private const SignalReading Unknown = SignalReading.Unknown;
    private const SignalReading Up = SignalReading.Up;
    private const SignalReading Down = SignalReading.Down;
    private const SignalReading Intercepted = SignalReading.Intercepted;

    /// <summary>
    /// An ordinary good moment as the first step of the build sees it: there is no broker to ask, so the state,
    /// the guard, and the engine's process are not asked; nothing is failing, so the direct path and the other
    /// exits are not asked either; and everything that is asked is up.
    /// </summary>
    private static readonly Evidence Good = Evidence.None
        .With(ProbeKind.LinkPrimary, Up)
        .With(ProbeKind.EngineController, Up)
        .With(ProbeKind.EngineTunnel, Up)
        .With(ProbeKind.EngineDns, Up)
        .With(ProbeKind.ExitSelected, Up)
        .With(ProbeKind.ClientProxy, Up)
        .With(ProbeKind.ClientTunnel, Up);

    private static Diagnosis Decide(Evidence evidence) => DiagnosisRules.Decide(evidence);

    // ---- the rows, in order ---------------------------------------------------------------------------------

    [Fact]
    public void Everything_that_is_asked_being_up_is_online()
    {
        Assert.Equal(Diagnosis.Online, Decide(Good));
        Assert.Equal(FollowUp.Nothing, DiagnosisRules.Follows(Diagnosis.Online));
    }

    [Fact]
    public void Row_1_a_network_that_a_person_stopped_is_stopped_whatever_else_is_seen()
    {
        var everythingWrong = Evidence.Kinds.Aggregate(Good, (evidence, kind) => evidence.With(kind, Down, Long)).WithNetwork(NetworkState.Stopped);

        Assert.Equal(Diagnosis.Stopped, Decide(Good.WithNetwork(NetworkState.Stopped)));
        Assert.Equal(Diagnosis.Stopped, Decide(everythingWrong));
        Assert.Equal(Diagnosis.Stopped, Decide(everythingWrong.WhileSettling()));
    }

    [Theory]
    [InlineData(NetworkState.Sealed, Down, Diagnosis.Unguarded)]
    [InlineData(NetworkState.Running, Down, Diagnosis.Unguarded)]
    [InlineData(NetworkState.Running, Up, Diagnosis.Online)]
    [InlineData(NetworkState.Running, Unknown, Diagnosis.Unclear)]
    [InlineData(NetworkState.NotAsked, Down, Diagnosis.Unclear)]
    [InlineData(NetworkState.Unknown, Down, Diagnosis.Unclear)]
    public void Row_2_a_started_network_whose_guard_is_not_in_force_is_unguarded(NetworkState network, SignalReading guard, Diagnosis expected)
    {
        Assert.Equal(expected, Decide(Good.WithNetwork(network).With(ProbeKind.GuardEffect, guard)));
    }

    [Fact]
    public void Row_2_comes_before_the_engine_being_down()
    {
        var both = Good.WithNetwork(NetworkState.Sealed).With(ProbeKind.GuardEffect, Down).With(ProbeKind.EngineProcess, Down);

        Assert.Equal(Diagnosis.Unguarded, Decide(both));
        Assert.Equal(FollowUp.RestoreGuard, DiagnosisRules.Follows(Diagnosis.Unguarded));
    }

    [Fact]
    public void Row_3_an_engine_whose_process_is_gone_is_down_at_once()
    {
        Assert.Equal(Diagnosis.EngineDown, Decide(Good.With(ProbeKind.EngineProcess, Down)));
        Assert.Equal(FollowUp.Recovery, DiagnosisRules.Follows(Diagnosis.EngineDown));
    }

    // A controller that misses a few answers is a hiccup. One that has been silent for ten seconds is not.
    [Theory]
    [InlineData(0, Diagnosis.Unclear)]
    [InlineData(4, Diagnosis.Unclear)]
    [InlineData(9.9, Diagnosis.Unclear)]
    [InlineData(10, Diagnosis.EngineDown)]
    [InlineData(600, Diagnosis.EngineDown)]
    public void Row_3_an_engine_whose_controller_has_been_silent_for_ten_seconds_is_down(double silentFor, Diagnosis expected)
    {
        Assert.Equal(expected, Decide(Good.With(ProbeKind.EngineController, Down, TimeSpan.FromSeconds(silentFor))));
    }

    [Theory]
    [InlineData(4, Diagnosis.Unclear)]
    [InlineData(10, Diagnosis.TunnelDown)]
    public void Row_4_an_engine_that_has_been_without_its_tunnel_for_ten_seconds_does_not_hold_the_traffic(double lostFor, Diagnosis expected)
    {
        Assert.Equal(expected, Decide(Good.With(ProbeKind.EngineTunnel, Down, TimeSpan.FromSeconds(lostFor))));
        Assert.Equal(FollowUp.Recovery, DiagnosisRules.Follows(Diagnosis.TunnelDown));
    }

    // A tunnel that the owner switched off is not a fault: the probe is not asked, and is left out.
    [Fact]
    public void Row_4_a_tunnel_that_is_switched_off_is_not_asked_about_and_is_not_a_fault()
    {
        var withoutTunnel = Good.With(ProbeKind.EngineTunnel, NotAsked).With(ProbeKind.ClientTunnel, NotAsked);

        Assert.Equal(Diagnosis.Online, Decide(withoutTunnel));
    }

    // What is known about the tunnel is known from the engine. While the engine does not answer, or has only
    // begun to again, a reading of the tunnel is from the engine before, and names no fault of this one.
    [Theory]
    [InlineData(Up, false, Diagnosis.TunnelDown)]
    [InlineData(NotAsked, false, Diagnosis.TunnelDown)]
    [InlineData(Up, true, Diagnosis.Unclear)]
    [InlineData(Unknown, false, Diagnosis.Unclear)]
    [InlineData(Down, false, Diagnosis.Unclear)]
    public void Row_4_is_believed_only_while_the_engine_answers(SignalReading controller, bool failing, Diagnosis expected)
    {
        var lost = Good.With(ProbeKind.EngineTunnel, Down, Long).With(ProbeKind.EngineController, controller, failing: failing);

        Assert.Equal(expected, Decide(lost));
    }

    // SECURITY INVARIANT: if every probe fails, the ones that ask nothing of the network included, the fault is in
    // the monitor and not in what it watches. No engine is called down for it.
    [Fact]
    public void When_nothing_answers_at_all_nothing_is_diagnosed()
    {
        var everything = Evidence.Kinds.Aggregate(Evidence.None, (evidence, kind) => evidence.With(kind, Down, Long));
        var standing = Evidence.Kinds.Where(kind => !DiagnosisRules.LocatesAFault(kind)).Aggregate(Good, (evidence, kind) => evidence.With(kind, Down, Long));
        var beginning = Evidence.Kinds.Where(kind => !DiagnosisRules.LocatesAFault(kind)).Aggregate(Good, (evidence, kind) => evidence.With(kind, Up, failing: true));

        Assert.All(new[] { everything, standing, beginning, standing.WhileSettling() }, evidence =>
        {
            Assert.True(DiagnosisRules.NothingAnswersAtAll(evidence));
            Assert.Equal(Diagnosis.Unclear, Decide(evidence));
        });

        // A person who stopped the network, and a guard that is off, are still said first.
        Assert.Equal(Diagnosis.Stopped, Decide(everything.WithNetwork(NetworkState.Stopped)));
        Assert.Equal(Diagnosis.Unguarded, Decide(everything.WithNetwork(NetworkState.Running)));
    }

    // One probe that still answers is enough to say that the monitor hears. Then an engine that is silent is
    // down, and one that answers and has lost its tunnel is without its tunnel.
    [Theory]
    [InlineData(ProbeKind.LinkPrimary, Diagnosis.EngineDown)]
    [InlineData(ProbeKind.EngineController, Diagnosis.TunnelDown)]
    [InlineData(ProbeKind.EngineTunnel, Diagnosis.EngineDown)]
    [InlineData(ProbeKind.ClientProxy, Diagnosis.EngineDown)]
    public void When_one_probe_still_answers_the_fault_is_not_the_monitors(ProbeKind answering, Diagnosis expected)
    {
        var standing = Evidence.Kinds.Where(kind => Good[kind].IsAsked).Aggregate(Good, (evidence, kind) => evidence.With(kind, Down, Long));
        var butOne = standing.With(answering, Up);

        Assert.False(DiagnosisRules.NothingAnswersAtAll(butOne));
        Assert.Equal(expected, Decide(butOne));
    }

    // Without a probe that asks nothing of the network, or with nothing but one, it cannot be told whether the
    // monitor hears, and the rule is not claimed.
    [Fact]
    public void Whether_nothing_answers_cannot_be_told_without_a_link_probe_or_with_that_alone()
    {
        var withoutLink = Evidence.None.With(ProbeKind.EngineController, Down, Long).With(ProbeKind.ClientProxy, Down, Long);
        var linkAlone = Evidence.None.With(ProbeKind.LinkPrimary, Down, Long);

        Assert.False(DiagnosisRules.NothingAnswersAtAll(withoutLink));
        Assert.Equal(Diagnosis.EngineDown, Decide(withoutLink));
        Assert.False(DiagnosisRules.NothingAnswersAtAll(linkAlone));
        Assert.Equal(Diagnosis.OfflineNoLink, Decide(linkAlone));
    }

    // Rows 3 and 4 need nothing else, and come before settling: an engine that is gone is gone, whatever the
    // Internet is doing and however lately the Mac woke.
    [Fact]
    public void Rows_3_and_4_hold_while_settling_and_while_the_internet_is_gone()
    {
        var noInternet = Good.WhileSettling().With(ProbeKind.LinkPrimary, Down).With(ProbeKind.DirectEngine, Down).With(ProbeKind.DirectOwn, Down);

        Assert.Equal(Diagnosis.EngineDown, Decide(noInternet.With(ProbeKind.EngineController, Down, Long)));
        Assert.Equal(Diagnosis.TunnelDown, Decide(noInternet.With(ProbeKind.EngineTunnel, Down, Long)));
    }

    [Fact]
    public void Row_5_while_settling_nothing_below_is_diagnosed()
    {
        var wrong = Good.With(ProbeKind.LinkPrimary, Down).With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down).With(ProbeKind.DirectEngine, Up);

        Assert.Equal(Diagnosis.Settling, Decide(wrong.WhileSettling()));
        Assert.Equal(Diagnosis.Settling, Decide(Good.WhileSettling()));
        Assert.Equal(FollowUp.Burst, DiagnosisRules.Follows(Diagnosis.Settling));
    }

    [Fact]
    public void Row_6_no_link_is_offline_and_nothing_follows()
    {
        var noLink = Good.With(ProbeKind.LinkPrimary, Down).With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down).With(ProbeKind.DirectEngine, Down);

        Assert.Equal(Diagnosis.OfflineNoLink, Decide(noLink));
        Assert.Equal(FollowUp.Nothing, DiagnosisRules.Follows(Diagnosis.OfflineNoLink));
    }

    [Fact]
    public void Row_7_something_else_answering_for_the_internet_is_a_sign_in_page()
    {
        var signIn = Good.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down).With(ProbeKind.DirectEngine, Down).With(ProbeKind.DirectOwn, Intercepted);

        Assert.Equal(Diagnosis.OfflineSignInPage, Decide(signIn));
        Assert.Equal(FollowUp.Nothing, DiagnosisRules.Follows(Diagnosis.OfflineSignInPage));
    }

    // Found by the property further down. The daemon's own check is asked only while the engine's test is not
    // up, so the two can disagree only for a moment; then the one that proved who answered is believed.
    [Fact]
    public void Row_7_does_not_apply_while_the_engine_itself_has_proof_that_the_internet_answers()
    {
        var disagreeing = Good.With(ProbeKind.DirectEngine, Up).With(ProbeKind.DirectOwn, Intercepted);

        Assert.Equal(SignalReading.Up, DiagnosisRules.DirectPath(disagreeing));
        Assert.Equal(Diagnosis.Online, Decide(disagreeing));
        Assert.Equal(Diagnosis.ExitsStalled, Decide(disagreeing.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down)));
    }

    [Fact]
    public void Row_8_a_direct_path_that_is_down_is_no_internet_and_nothing_follows()
    {
        var outage = Good.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down).With(ProbeKind.ClientProxy, Down).With(ProbeKind.DirectEngine, Down).With(ProbeKind.DirectOwn, Down);

        Assert.Equal(Diagnosis.OfflineNoInternet, Decide(outage));
        Assert.Equal(FollowUp.Nothing, DiagnosisRules.Follows(Diagnosis.OfflineNoInternet));
    }

    [Fact]
    public void Row_9_a_dead_exit_while_another_works_is_told_and_nothing_is_done()
    {
        var deadExit = Good.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Up).With(ProbeKind.DirectEngine, Up).With(ProbeKind.ClientProxy, Down).With(ProbeKind.ClientTunnel, Down);

        Assert.Equal(Diagnosis.ExitDown, Decide(deadExit));
        Assert.Equal(FollowUp.Nothing, DiagnosisRules.Follows(Diagnosis.ExitDown));

        // Nothing follows from it, and an exit that answers is itself the proof that the Internet does: it is
        // said whether or not the direct path has been heard from.
        Assert.Equal(Diagnosis.ExitDown, Decide(deadExit.With(ProbeKind.DirectEngine, Unknown)));
        Assert.Equal(Diagnosis.ExitDown, Decide(deadExit.With(ProbeKind.DirectEngine, NotAsked)));

        // Another exit that is up while its latest answer failed is not seen to work.
        Assert.Equal(Diagnosis.Unclear, Decide(deadExit.With(ProbeKind.ExitAny, Up, failing: true)));
    }

    [Fact]
    public void Row_10_every_exit_dead_while_the_direct_path_works_is_the_fault_a_restart_cures()
    {
        var stalled = Good.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down).With(ProbeKind.DirectEngine, Up);

        Assert.Equal(Diagnosis.ExitsStalled, Decide(stalled));
        Assert.Equal(FollowUp.SoftResetThenRecovery, DiagnosisRules.Follows(Diagnosis.ExitsStalled));
    }

    [Theory]
    [InlineData(ProbeKind.ClientProxy)]
    [InlineData(ProbeKind.ClientTunnel)]
    public void Row_11_exits_that_work_while_a_request_does_not_come_back_is_a_broken_path(ProbeKind request)
    {
        var broken = Good.With(request, Down).With(ProbeKind.DirectEngine, Up);

        Assert.Equal(Diagnosis.PathBroken, Decide(broken));
        Assert.Equal(FollowUp.SoftResetThenRecovery, DiagnosisRules.Follows(Diagnosis.PathBroken));

        // Exits that are up while their latest answer failed do not "test fine".
        Assert.Equal(Diagnosis.Unclear, Decide(broken.With(ProbeKind.ExitSelected, Up, failing: true)));
    }

    // Row 4 gives the tunnel ten seconds. Until they are over, a request that does not come back is the tunnel's
    // doing, and is not called a broken path, which would lead to a restart sooner.
    [Theory]
    [InlineData(Up, true)]
    [InlineData(Unknown, false)]
    [InlineData(Down, false)]
    public void Row_11_does_not_apply_while_the_tunnel_itself_is_in_doubt(SignalReading tunnel, bool failing)
    {
        var broken = Good.With(ProbeKind.ClientTunnel, Down).With(ProbeKind.DirectEngine, Up);

        Assert.Equal(Diagnosis.PathBroken, Decide(broken));
        Assert.Equal(Diagnosis.PathBroken, Decide(broken.With(ProbeKind.EngineTunnel, NotAsked)));
        Assert.Equal(Diagnosis.Unclear, Decide(broken.With(ProbeKind.EngineTunnel, tunnel, tunnel == Down ? Brief : default, failing)));
    }

    // SECURITY INVARIANT: rows 10 and 11 lead to a restart, so they need the direct path up, freshly seen.
    // Unknown is not enough, and neither is not having asked.
    [Theory]
    [InlineData(NotAsked, NotAsked)]
    [InlineData(Unknown, NotAsked)]
    [InlineData(Unknown, Unknown)]
    [InlineData(Down, Unknown)]
    [InlineData(NotAsked, Unknown)]
    public void Rows_10_and_11_do_not_apply_until_the_direct_path_has_been_seen_up(SignalReading directEngine, SignalReading directOwn)
    {
        AssertNoRestartWithout(Good.With(ProbeKind.DirectEngine, directEngine).With(ProbeKind.DirectOwn, directOwn));
    }

    // SECURITY INVARIANT: a signal that is still called up while its latest answer failed is not proof. The
    // provider goes down: the exits have had their three failures and the direct path only two.
    [Theory]
    [InlineData(true, NotAsked, false)]
    [InlineData(true, Unknown, false)]
    [InlineData(true, Up, true)]
    public void Rows_10_and_11_do_not_apply_while_the_direct_path_is_up_and_failing(bool engineFailing, SignalReading directOwn, bool ownFailing)
    {
        AssertNoRestartWithout(Good.With(ProbeKind.DirectEngine, Up, failing: engineFailing).With(ProbeKind.DirectOwn, directOwn, failing: ownFailing));
    }

    private static void AssertNoRestartWithout(Evidence unconfirmed)
    {
        Assert.NotEqual(Up, DiagnosisRules.DirectPath(unconfirmed));

        Assert.Equal(Diagnosis.Unclear, Decide(unconfirmed.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Down)));
        Assert.Equal(Diagnosis.Unclear, Decide(unconfirmed.With(ProbeKind.ClientTunnel, Down)));
        Assert.Equal(FollowUp.Burst, DiagnosisRules.Follows(Diagnosis.Unclear));
    }

    [Fact]
    public void Row_10_does_not_apply_while_it_is_not_known_whether_another_exit_works()
    {
        var undecided = Good.With(ProbeKind.ExitSelected, Down).With(ProbeKind.ExitAny, Unknown).With(ProbeKind.DirectEngine, Up);

        Assert.Equal(Diagnosis.Unclear, Decide(undecided));
    }

    // The price of an exit that may not be probed, stated in the design: a stalled exit is then only suspected.
    [Fact]
    public void An_exit_in_use_that_may_not_be_probed_leaves_the_requests_unasked_and_the_diagnosis_clear()
    {
        var unprobed = Good.With(ProbeKind.ExitSelected, NotAsked).With(ProbeKind.ClientProxy, NotAsked).With(ProbeKind.ClientTunnel, NotAsked);

        Assert.Equal(Diagnosis.Online, Decide(unprobed));
        Assert.Equal(Diagnosis.EngineDown, Decide(unprobed.With(ProbeKind.EngineController, Down, Long)));
    }

    [Theory]
    [InlineData(NetworkState.NotAsked, Diagnosis.Online)]
    [InlineData(NetworkState.Running, Diagnosis.Online)]
    [InlineData(NetworkState.Sealed, Diagnosis.Unclear)]
    [InlineData(NetworkState.Unknown, Diagnosis.Unclear)]
    public void Row_12_needs_the_broker_to_say_running_once_there_is_a_broker(NetworkState network, Diagnosis expected)
    {
        Assert.Equal(expected, Decide(Good.WithNetwork(network)));
    }

    // The two probes of the direct path and the one for the other exits are brought in only while something is
    // failing, to say where the fault is. They do not decide whether all is well: otherwise one lost answer,
    // which brings them in, would make a working network unclear until they had answered twice.
    [Theory]
    [InlineData(ProbeKind.DirectEngine)]
    [InlineData(ProbeKind.DirectOwn)]
    [InlineData(ProbeKind.ExitAny)]
    public void Row_12_is_said_of_the_standing_probes_and_not_of_the_ones_that_only_locate_a_fault(ProbeKind locating)
    {
        Assert.True(DiagnosisRules.LocatesAFault(locating));
        Assert.Equal(Diagnosis.Online, Decide(Good.With(locating, Unknown)));
        Assert.Equal(Diagnosis.Unclear, Decide(Evidence.None.With(locating, Up)));
        Assert.Equal(3, Evidence.Kinds.Count(DiagnosisRules.LocatesAFault));
    }

    [Fact]
    public void Row_13_nothing_asked_and_nothing_known_is_unclear_not_online()
    {
        Assert.Equal(Diagnosis.Unclear, Decide(Evidence.None));
        Assert.Equal(Diagnosis.Unclear, Decide(Good.With(ProbeKind.EngineDns, Unknown)));
        Assert.Equal(Diagnosis.Unclear, Decide(Good.With(ProbeKind.EngineDns, Down)));
    }

    // ---- the direct path ------------------------------------------------------------------------------------

    [Theory]
    [InlineData(Up, NotAsked, Up)]
    [InlineData(Up, Down, Up)]
    [InlineData(Down, Up, Up)]
    [InlineData(Unknown, Up, Up)]
    [InlineData(NotAsked, Up, Up)]
    [InlineData(NotAsked, NotAsked, NotAsked)]
    [InlineData(Down, NotAsked, Down)]
    [InlineData(Down, Down, Down)]
    [InlineData(Down, Intercepted, Down)]
    [InlineData(Unknown, Down, Down)]
    [InlineData(NotAsked, Down, Down)]
    [InlineData(Down, Unknown, Unknown)]
    [InlineData(Unknown, Unknown, Unknown)]
    [InlineData(Unknown, NotAsked, Unknown)]
    [InlineData(NotAsked, Unknown, Unknown)]
    public void The_direct_path_is_what_its_two_probes_say_together(SignalReading engine, SignalReading own, SignalReading expected)
    {
        Assert.Equal(expected, DiagnosisRules.DirectPath(Evidence.None.With(ProbeKind.DirectEngine, engine).With(ProbeKind.DirectOwn, own)));
    }

    // Up, for the direct path, means seen up: with a success for its last answer. One that has begun to fail is
    // neither up nor down yet.
    [Fact]
    public void A_direct_path_that_is_up_and_failing_is_not_up()
    {
        var wavering = Evidence.None.With(ProbeKind.DirectEngine, Up, failing: true);

        Assert.Equal(Unknown, DiagnosisRules.DirectPath(wavering));
        Assert.Equal(Unknown, DiagnosisRules.DirectPath(wavering.With(ProbeKind.DirectOwn, Up, failing: true)));
        Assert.Equal(Up, DiagnosisRules.DirectPath(wavering.With(ProbeKind.DirectOwn, Up)));
        Assert.Equal(Down, DiagnosisRules.DirectPath(wavering.With(ProbeKind.DirectOwn, Down)));
        Assert.True(new SignalView(Up, TimeSpan.Zero).IsSeenUp);
        Assert.False(new SignalView(Up, TimeSpan.Zero, Failing: true).IsSeenUp);
        Assert.False(new SignalView(Down, Brief).IsSeenUp);
    }

    [Fact]
    public void Every_diagnosis_has_what_follows_it_written_down()
    {
        var follows = Enum.GetValues<Diagnosis>().ToDictionary(diagnosis => diagnosis, DiagnosisRules.Follows);

        Assert.Equal(13, follows.Count);
        Assert.Equal(
            [Diagnosis.EngineDown, Diagnosis.TunnelDown, Diagnosis.ExitsStalled, Diagnosis.PathBroken],
            follows.Where(entry => LeadsToARestart(entry.Value)).Select(entry => entry.Key));
        Assert.Equal([Diagnosis.Unguarded], follows.Where(entry => entry.Value == FollowUp.RestoreGuard).Select(entry => entry.Key));
        Assert.Equal([Diagnosis.Settling, Diagnosis.Unclear], follows.Where(entry => entry.Value == FollowUp.Burst).Select(entry => entry.Key));
    }

    // ---- the properties, over every combination ----------------------------------------------------------------

    private static bool LeadsToARestart(FollowUp follows) => follows is FollowUp.Recovery or FollowUp.SoftResetThenRecovery;

    private static bool EngineIsNotHoldingTheTraffic(Evidence evidence) =>
        evidence[ProbeKind.EngineProcess].IsDown
        || evidence[ProbeKind.EngineController].IsDownFor(DiagnosisRules.Sustained)
        || evidence[ProbeKind.EngineTunnel].IsDownFor(DiagnosisRules.Sustained);

    /// <summary>One way a signal can stand.</summary>
    private readonly record struct Shown(SignalReading Reading, TimeSpan FailingFor = default, bool Failing = false);

    private static readonly Shown Wavering = new(Up, Failing: true);

    private static readonly Shown[] Plain = [new(NotAsked), new(Unknown), new(Up), new(Down, Brief, true)];

    private static readonly Shown[] PlainOrWavering = [.. Plain, Wavering];

    private static readonly Shown[] Timed = [.. PlainOrWavering, new(Down, Long, true)];

    private static readonly Shown[] Interceptable = [.. PlainOrWavering, new(Intercepted, Brief, true)];

    /// <summary>
    /// The signals the rows can tell apart, each with every way it can stand that some row looks at. The ones
    /// that are taken as proof of something, or as a reason not to believe something else, can also be up
    /// and failing.
    /// </summary>
    private static readonly (ProbeKind Kind, Shown[] Shown)[] Axes =
    [
        (ProbeKind.EngineProcess, Plain),
        (ProbeKind.EngineController, Timed),
        (ProbeKind.EngineTunnel, Timed),
        (ProbeKind.LinkPrimary, PlainOrWavering),
        (ProbeKind.DirectEngine, PlainOrWavering),
        (ProbeKind.DirectOwn, Interceptable),
        (ProbeKind.ExitSelected, PlainOrWavering),
        (ProbeKind.ExitAny, PlainOrWavering),
        (ProbeKind.ClientProxy, Plain),
        (ProbeKind.ClientTunnel, Plain),
    ];

    /// <summary>How many combinations there are in one surrounding: every axis, settling or not.</summary>
    private static readonly long InOneSurrounding = Axes.Aggregate(2L, (count, axis) => count * axis.Shown.Length);

    // What the broker, the guard, and the resolver say does not decide any row that leads to a restart, so a
    // few settings of them stand for all, and everything else is tried in every combination.
    private static readonly (NetworkState Network, SignalReading Guard, SignalReading Dns)[] Surroundings =
    [
        (NetworkState.NotAsked, NotAsked, Up),
        (NetworkState.Running, Up, Up),
    ];

    private static readonly (NetworkState Network, SignalReading Guard, SignalReading Dns)[] OtherSurroundings =
    [
        (NetworkState.Running, Down, NotAsked),
        (NetworkState.Sealed, Up, Unknown),
        (NetworkState.Sealed, Down, Down),
        (NetworkState.Unknown, NotAsked, Up),
        (NetworkState.Stopped, Down, Down),
        (NetworkState.Stopped, Up, Up),
        (NetworkState.NotAsked, Unknown, Down),
    ];

    private static Evidence Around((NetworkState Network, SignalReading Guard, SignalReading Dns) around, bool settling) =>
        Evidence.None.WithNetwork(around.Network).With(ProbeKind.GuardEffect, around.Guard).With(ProbeKind.EngineDns, around.Dns).WhileSettling(settling);

    private static Evidence With(Evidence evidence, ProbeKind kind, Shown shown) => evidence.With(kind, shown.Reading, shown.FailingFor, shown.Failing);

    /// <summary>
    /// Every combination in one surrounding, each handed to the visitor once. The first axes are shared out
    /// among the processors, so the visitor is called from several threads at a time.
    /// </summary>
    private static void ForEveryCombination((NetworkState Network, SignalReading Guard, SignalReading Dns) around, Action<Evidence> visit)
    {
        const int Shared = 3;
        var beginnings = new List<Evidence> { Around(around, settling: false), Around(around, settling: true) };
        for (var axis = 0; axis < Shared; axis++)
        {
            beginnings = [.. beginnings.SelectMany(evidence => Axes[axis].Shown.Select(shown => With(evidence, Axes[axis].Kind, shown)))];
        }

        Parallel.ForEach(beginnings, beginning => Each(beginning, Shared, visit));
    }

    private static void Each(Evidence evidence, int axis, Action<Evidence> visit)
    {
        if (axis == Axes.Length)
        {
            visit(evidence);
            return;
        }

        var (kind, ways) = Axes[axis];
        foreach (var shown in ways)
        {
            Each(With(evidence, kind, shown), axis + 1, visit);
        }
    }

    /// <summary>The combination at one place in a surrounding, without walking to it.</summary>
    private static Evidence CombinationAt((NetworkState Network, SignalReading Guard, SignalReading Dns) around, long place)
    {
        var evidence = Around(around, settling: place % 2 == 1);
        place /= 2;
        foreach (var (kind, ways) in Axes)
        {
            evidence = With(evidence, kind, ways[(int)(place % ways.Length)]);
            place /= ways.Length;
        }

        return evidence;
    }

    /// <summary>One combination in every 97 of a surrounding, for what does not need them all.</summary>
    private static IEnumerable<Evidence> Sampled((NetworkState Network, SignalReading Guard, SignalReading Dns) around)
    {
        for (var place = 0L; place < InOneSurrounding; place += 97)
        {
            yield return CombinationAt(around, place);
        }
    }

    /// <summary>One combination in every 97, in every surrounding.</summary>
    private static IEnumerable<Evidence> ASample() => Surroundings.Concat(OtherSurroundings).SelectMany(Sampled);

    [Fact]
    public void The_sample_is_taken_from_the_same_combinations_and_takes_none_twice()
    {
        var around = Surroundings[0];
        var sample = Sampled(around).ToList();

        Assert.Equal(17_280_000, InOneSurrounding);
        Assert.Equal((InOneSurrounding + 96) / 97, sample.Count);
        Assert.Equal(sample.Count, sample.Distinct().Count());
        Assert.Equal(Around(around, settling: false).With(ProbeKind.EngineProcess, NotAsked), CombinationAt(around, 0));
        Assert.Equal(Axes.Aggregate(Around(around, settling: true), (evidence, axis) => With(evidence, axis.Kind, axis.Shown[^1])), CombinationAt(around, InOneSurrounding - 1));
    }

    // SECURITY INVARIANT: principle 1 written as a rule. Over every combination of signals, no diagnosis that
    // leads to a restart is made unless the direct path is up, or the engine is gone, silent, or without its
    // tunnel. An outage at the provider, a sign-in page, a dead exit, a lost probe, or a Mac that has just woken
    // never restarts a healthy engine.
    [Fact]
    public void No_restart_follows_unless_the_direct_path_is_up_or_the_engine_is_not_holding_the_traffic()
    {
        var (tried, restarts) = (0L, 0L);
        var wrong = new System.Collections.Concurrent.ConcurrentQueue<string>();

        void Check(Evidence evidence)
        {
            Interlocked.Increment(ref tried);
            var diagnosis = Decide(evidence);
            if (!LeadsToARestart(DiagnosisRules.Follows(diagnosis)))
            {
                return;
            }

            Interlocked.Increment(ref restarts);
            if (DiagnosisRules.DirectPath(evidence) != Up && !EngineIsNotHoldingTheTraffic(evidence))
            {
                wrong.Enqueue($"{diagnosis} would restart the engine without evidence on both sides: {Describe(evidence)}");
            }

            // Up, for this, is seen up: a signal that is called up while its latest answer failed proves nothing.
            if (diagnosis is Diagnosis.ExitsStalled or Diagnosis.PathBroken && !evidence[ProbeKind.DirectEngine].IsSeenUp && !evidence[ProbeKind.DirectOwn].IsSeenUp)
            {
                wrong.Enqueue($"{diagnosis} would restart the engine on a direct path that is not seen up: {Describe(evidence)}");
            }

            if (evidence.Network == NetworkState.Stopped)
            {
                wrong.Enqueue($"{diagnosis} would restart the engine of a network that a person stopped: {Describe(evidence)}");
            }

            if (DiagnosisRules.NothingAnswersAtAll(evidence))
            {
                wrong.Enqueue($"{diagnosis} would restart the engine while nothing answers at all: {Describe(evidence)}");
            }
        }

        foreach (var around in Surroundings)
        {
            ForEveryCombination(around, Check);
        }

        foreach (var evidence in OtherSurroundings.SelectMany(Sampled))
        {
            Check(evidence);
        }

        Assert.True(wrong.IsEmpty, wrong.FirstOrDefault());

        // Guards the loop against passing by trying nothing, by trying a combination twice or not at all, or by
        // never reaching a restart.
        Assert.Equal((Surroundings.Length * InOneSurrounding) + OtherSurroundings.Sum(around => Sampled(around).LongCount()), tried);
        Assert.True(tried > 34_000_000, $"Only {tried} combinations were tried.");
        Assert.True(restarts > 1_000_000, $"Only {restarts} combinations led to a restart.");
    }

    // A signal that begins to fail is less evidence, never more: it never turns "nothing" into a restart.
    [Fact]
    public void A_signal_that_begins_to_fail_never_turns_nothing_into_a_restart()
    {
        var tried = 0;
        foreach (var evidence in Surroundings.SelectMany(Sampled))
        {
            if (LeadsToARestart(DiagnosisRules.Follows(Decide(evidence))))
            {
                continue;
            }

            foreach (var (kind, signal) in evidence.Signals.Where(signal => signal.Value.IsSeenUp))
            {
                tried++;
                var wavering = evidence.With(kind, Up, failing: true);
                if (LeadsToARestart(DiagnosisRules.Follows(Decide(wavering))))
                {
                    Assert.Fail($"{kind} beginning to fail turned {Decide(evidence)} into {Decide(wavering)}: {Describe(wavering)}");
                }
            }
        }

        Assert.True(tried > 500_000, $"Only {tried} combinations were tried.");
    }

    // Making what is known about the direct path worse never turns "nothing" into a restart.
    [Fact]
    public void A_direct_path_that_fails_never_turns_nothing_into_a_restart()
    {
        var tried = 0;
        foreach (var evidence in Surroundings.SelectMany(Sampled))
        {
            if (LeadsToARestart(DiagnosisRules.Follows(Decide(evidence))))
            {
                continue;
            }

            foreach (var worse in new[]
            {
                evidence.With(ProbeKind.DirectEngine, Down, Brief),
                evidence.With(ProbeKind.DirectOwn, Down, Brief),
                evidence.With(ProbeKind.DirectOwn, Intercepted, Brief),
                evidence.With(ProbeKind.DirectEngine, Down, Brief).With(ProbeKind.DirectOwn, Down, Brief),
                evidence.With(ProbeKind.DirectEngine, Unknown).With(ProbeKind.DirectOwn, Unknown),
                evidence.With(ProbeKind.DirectEngine, NotAsked).With(ProbeKind.DirectOwn, NotAsked),
            })
            {
                tried++;
                if (LeadsToARestart(DiagnosisRules.Follows(Decide(worse))))
                {
                    Assert.Fail($"A failing direct path turned {Decide(evidence)} into {Decide(worse)}: {Describe(worse)}");
                }
            }
        }

        Assert.True(tried > 200_000, $"Only {tried} combinations were tried.");
    }

    // An unknown signal never counts as down, and neither does one that is not asked: with no signal down, no
    // fault is ever diagnosed.
    [Fact]
    public void With_no_signal_down_no_fault_is_diagnosed()
    {
        var tried = 0;
        foreach (var evidence in ASample())
        {
            if (evidence.Signals.Any(signal => signal.Value.IsDown))
            {
                continue;
            }

            tried++;
            var diagnosis = Decide(evidence);
            Assert.True(
                diagnosis is Diagnosis.Stopped or Diagnosis.Settling or Diagnosis.Online or Diagnosis.Unclear,
                $"{diagnosis} was diagnosed with nothing down: {Describe(evidence)}");
        }

        Assert.True(tried > 5_000, $"Only {tried} combinations were tried.");
    }

    // The diagnosis is a function of the evidence and of nothing else: the same evidence, the same answer,
    // whenever and however often it is asked. That is what lets a stored episode be replayed as a test.
    [Fact]
    public void The_same_evidence_always_gives_the_same_diagnosis()
    {
        foreach (var evidence in Surroundings.SelectMany(Sampled).Take(20_000))
        {
            var rebuilt = evidence.Signals.Aggregate(
                Evidence.None.WithNetwork(evidence.Network).WhileSettling(evidence.Settling),
                (copy, signal) => copy.With(signal.Key, signal.Value.Reading, signal.Value.FailingFor, signal.Value.Failing));

            Assert.Equal(evidence, rebuilt);
            Assert.Equal(evidence.GetHashCode(), rebuilt.GetHashCode());
            Assert.Equal(Decide(evidence), Decide(rebuilt));
        }
    }

    [Fact]
    public void Every_diagnosis_can_be_reached()
    {
        var reached = ASample().Select(Decide).Distinct().Order().ToList();

        Assert.Equal(Enum.GetValues<Diagnosis>().Order(), reached);
    }

    private static string Describe(Evidence evidence) =>
        $"network {evidence.Network}, settling {evidence.Settling}, "
        + string.Join(", ", evidence.Signals.Where(signal => signal.Value.IsAsked).Select(signal => $"{signal.Key} {signal.Value.Reading} {signal.Value.FailingFor.TotalSeconds}s{(signal.Value.Failing ? " failing" : string.Empty)}"));
}
