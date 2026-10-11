using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// Episodes: what the monitor comes to, and when, as a made-up world changes under it. Time is the test's, in
/// half-second steps, and every probe answers at once with whatever the world says at that moment.
/// </summary>
public sealed class WatchTests
{
    /// <summary>The probes the first step of the build has: no broker, and no check of the daemon's own outside the tunnel.</summary>
    private static readonly ProbeKind[] FirstStep =
    [
        ProbeKind.LinkPrimary, ProbeKind.DirectEngine, ProbeKind.EngineController, ProbeKind.EngineTunnel, ProbeKind.EngineDns,
        ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.ClientProxy, ProbeKind.ClientTunnel,
    ];

    private static readonly ProbeKind[] AskedOfTheEngine = [ProbeKind.DirectEngine, ProbeKind.EngineTunnel, ProbeKind.ExitSelected, ProbeKind.ExitAny];

    private static readonly ProbeKind[] ThroughTheEngine = [ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel];

    private sealed class Timeline(IEnumerable<ProbeKind>? available = null, WatchRules? rules = null)
    {
        private double _now;

        public Watch Watch { get; } = new(rules ?? WatchRules.Default, available ?? FirstStep);

        /// <summary>What each probe answers at a moment. Everything answers yes unless a test says otherwise.</summary>
        public Func<ProbeKind, double, ProbeReply> World { get; set; } = (_, _) => ProbeReply.Yes;

        public List<(double At, Diagnosis Diagnosis)> Changes { get; } = [];

        public List<DiagnosisChange> Records { get; } = [];

        public Dictionary<ProbeKind, List<double>> Asked { get; } = Enum.GetValues<ProbeKind>().ToDictionary(kind => kind, _ => new List<double>());

        public Diagnosis? Now => Watch.Diagnosis;

        public IEnumerable<Diagnosis> Diagnoses => Changes.Select(change => change.Diagnosis);

        public void Trigger(Trigger trigger) => Watch.Triggered(trigger, TimeSpan.FromSeconds(_now));

        public Timeline RunUntil(double seconds)
        {
            // Up to the moment named and not including it, so that what a test does next happens at that moment.
            for (; _now < seconds; _now += 0.5)
            {
                var now = TimeSpan.FromSeconds(_now);
                foreach (var kind in Watch.Due(now))
                {
                    Watch.Asked(kind, now);
                    Asked[kind].Add(_now);
                    Watch.Heard(kind, World(kind, _now), now);
                }

                if (Watch.Conclude(now) is { } change)
                {
                    Changes.Add((_now, change.Current));
                    Records.Add(change);
                }
            }

            return this;
        }

        public IEnumerable<(double At, Diagnosis Diagnosis)> ChangesSince(double seconds) => Changes.Where(change => change.At >= seconds);

        /// <summary>Every diagnosis that would have led to a restart, from a moment on.</summary>
        public IEnumerable<(double At, Diagnosis Diagnosis)> Restarts(double since = 0) => ChangesSince(since).Where(change => LeadsToARestart(change.Diagnosis));
    }

    private static readonly ProbeKind[] EveryProbe = [.. Evidence.Kinds];

    private static readonly ProbeKind[] DeadExit = [ProbeKind.ExitSelected, ProbeKind.ClientProxy, ProbeKind.ClientTunnel];

    private static readonly ProbeKind[] EveryExitDead = [ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel];

    private static readonly ProbeKind[] ProviderDown = [ProbeKind.DirectEngine, ProbeKind.DirectOwn, ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel];

    private static TimeSpan S(double seconds) => TimeSpan.FromSeconds(seconds);

    private static bool LeadsToARestart(Diagnosis diagnosis) =>
        DiagnosisRules.Follows(diagnosis) is FollowUp.Recovery or FollowUp.SoftResetThenRecovery;

    // ---- starting -------------------------------------------------------------------------------------------

    [Fact]
    public void A_monitor_that_starts_beside_a_working_network_settles_and_then_says_online()
    {
        var timeline = new Timeline().RunUntil(60);

        Assert.Equal([(0, Diagnosis.Unclear), (2, Diagnosis.Settling), (10, Diagnosis.Online)], timeline.Changes);
    }

    [Fact]
    public void Nothing_is_asked_about_the_direct_path_or_the_other_exits_while_nothing_is_failing()
    {
        var timeline = new Timeline().RunUntil(600);

        Assert.Empty(timeline.Asked[ProbeKind.DirectEngine]);
        Assert.Empty(timeline.Asked[ProbeKind.ExitAny]);
        Assert.Equal(SignalReading.NotAsked, timeline.Watch.SignalOf(ProbeKind.DirectEngine).Reading);
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    // What it adds to the network when nothing is the matter: a few connections a minute.
    [Fact]
    public void In_ten_quiet_minutes_it_asks_each_probe_at_its_own_steady_pace()
    {
        var timeline = new Timeline().RunUntil(660);
        int Between(ProbeKind kind) => timeline.Asked[kind].Count(at => at is >= 60 and < 660);

        Assert.Equal(120, Between(ProbeKind.EngineController));
        Assert.Equal(40, Between(ProbeKind.LinkPrimary));
        Assert.Equal(40, Between(ProbeKind.EngineTunnel));
        Assert.Equal(20, Between(ProbeKind.EngineDns));
        Assert.InRange(Between(ProbeKind.ExitSelected), 13, 14);
        Assert.InRange(Between(ProbeKind.ClientProxy), 13, 14);
        Assert.InRange(Between(ProbeKind.ClientTunnel), 13, 14);

        // What leaves this Mac for somewhere else: the three requests and the name lookup. Six a minute.
        var leaving = ThroughTheEngine.Append(ProbeKind.ExitSelected).Sum(Between);
        Assert.InRange(leaving / 10.0, 5, 7);
    }

    [Fact]
    public void A_probe_that_does_not_exist_is_never_asked_and_never_makes_the_diagnosis_unclear()
    {
        var timeline = new Timeline([ProbeKind.EngineController, ProbeKind.LinkPrimary]).RunUntil(60);

        Assert.Equal(Diagnosis.Online, timeline.Now);
        Assert.All(Enum.GetValues<ProbeKind>().Except([ProbeKind.EngineController, ProbeKind.LinkPrimary]), kind => Assert.Empty(timeline.Asked[kind]));
    }

    [Fact]
    public void Probes_can_be_given_different_moments_to_start_at_so_that_they_do_not_line_up()
    {
        var watch = new Watch(WatchRules.Default, FirstStep, kind => TimeSpan.FromSeconds((int)kind));

        Assert.Empty(watch.Due(TimeSpan.Zero));
        Assert.Equal(TimeSpan.FromSeconds((int)ProbeKind.LinkPrimary), watch.NextDue());
        Assert.Equal([ProbeKind.LinkPrimary], watch.Due(TimeSpan.FromSeconds(2)));
    }

    // ---- faults that a restart cures --------------------------------------------------------------------------

    private static Func<ProbeKind, double, ProbeReply> EngineGoneAt(double moment) => (kind, at) =>
        at < moment || kind == ProbeKind.LinkPrimary ? ProbeReply.Yes
        : AskedOfTheEngine.Contains(kind) ? ProbeReply.CouldNotAsk
        : ProbeReply.No;

    // The target: a hard engine fault is diagnosed within 15 seconds while the Mac is awake.
    [Theory]
    [InlineData(100)]
    [InlineData(101.5)]
    [InlineData(103)]
    [InlineData(104.5)]
    public void An_engine_that_is_gone_is_diagnosed_within_fifteen_seconds(double goneAt)
    {
        var timeline = new Timeline { World = EngineGoneAt(goneAt) }.RunUntil(200);

        var found = timeline.Changes.First(change => change.Diagnosis == Diagnosis.EngineDown);
        Assert.InRange(found.At - goneAt, 10, 15);
        Assert.Equal(Diagnosis.EngineDown, timeline.Now);

        // Nothing else that leads to a restart was said on the way, and nothing was said about the Internet:
        // the engine, through which that is asked, could not be asked.
        Assert.DoesNotContain(timeline.ChangesSince(goneAt), change => change.Diagnosis is Diagnosis.ExitsStalled or Diagnosis.PathBroken or Diagnosis.OfflineNoInternet);
    }

    [Fact]
    public void An_engine_that_comes_back_is_given_time_to_settle_and_is_then_online()
    {
        var timeline = new Timeline { World = (kind, at) => at >= 140 ? ProbeReply.Yes : EngineGoneAt(100)(kind, at) }.RunUntil(200);

        // One answer does not make it up again: for a moment it is neither down nor up, and that is said.
        var back = timeline.ChangesSince(140).ToList();
        Assert.Equal([Diagnosis.Unclear, Diagnosis.Settling, Diagnosis.Online], back.Select(change => change.Diagnosis));
        Assert.InRange(back[0].At, 140, 145);
        Assert.InRange(back[1].At - back[0].At, 2, 5);
        Assert.Equal(8, back[2].At - back[1].At);
    }

    [Fact]
    public void An_engine_that_loses_its_tunnel_is_diagnosed_and_one_whose_tunnel_is_switched_off_is_not()
    {
        var lost = new Timeline { World = (kind, at) => at >= 100 && kind is ProbeKind.EngineTunnel or ProbeKind.ClientTunnel or ProbeKind.EngineDns ? ProbeReply.No : ProbeReply.Yes }.RunUntil(200);
        var off = new Timeline { World = (kind, at) => at >= 100 && kind is ProbeKind.EngineTunnel or ProbeKind.ClientTunnel ? ProbeReply.DoesNotApply : ProbeReply.Yes }.RunUntil(200);

        Assert.InRange(lost.Changes.First(change => change.Diagnosis == Diagnosis.TunnelDown).At, 110, 125);
        Assert.Empty(off.ChangesSince(100));
        Assert.Equal(Diagnosis.Online, off.Now);
        Assert.Equal(SignalReading.NotAsked, off.Watch.SignalOf(ProbeKind.EngineTunnel).Reading);
    }

    [Fact]
    public void A_tunnel_that_is_switched_on_again_is_asked_about_again()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 100 and < 200 && kind == ProbeKind.EngineTunnel ? ProbeReply.DoesNotApply : ProbeReply.Yes }.RunUntil(300);

        Assert.Equal(SignalReading.Up, timeline.Watch.SignalOf(ProbeKind.EngineTunnel).Reading);
        Assert.Contains(timeline.Asked[ProbeKind.EngineTunnel], at => at is > 110 and < 200);
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    [Fact]
    public void Every_exit_dead_while_the_direct_path_answers_is_exits_stalled()
    {
        var timeline = new Timeline { World = (kind, at) => at >= 100 && (kind is ProbeKind.ExitSelected or ProbeKind.ExitAny || ThroughTheEngine.Contains(kind)) ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);

        Assert.Equal(Diagnosis.ExitsStalled, timeline.Now);
        Assert.NotEmpty(timeline.Asked[ProbeKind.DirectEngine]);
        Assert.Equal(SignalReading.Up, timeline.Watch.SignalOf(ProbeKind.DirectEngine).Reading);
    }

    [Fact]
    public void Exits_that_work_while_a_request_does_not_come_back_is_a_broken_path()
    {
        var timeline = new Timeline { World = (kind, at) => at >= 100 && kind is ProbeKind.ClientTunnel or ProbeKind.EngineDns ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);

        Assert.Equal(Diagnosis.PathBroken, timeline.Now);
    }

    // ---- what must never restart a healthy engine --------------------------------------------------------------

    public static TheoryData<string, ProbeKind[], Diagnosis> Outside => new()
    {
        { "the provider is down", [ProbeKind.DirectEngine, ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel], Diagnosis.OfflineNoInternet },
        { "the cable is out", [ProbeKind.LinkPrimary, ProbeKind.DirectEngine, ProbeKind.ExitSelected, ProbeKind.ExitAny, ProbeKind.EngineDns, ProbeKind.ClientProxy, ProbeKind.ClientTunnel], Diagnosis.OfflineNoLink },
        { "the exit in use is dead", [ProbeKind.ExitSelected, ProbeKind.ClientProxy, ProbeKind.ClientTunnel], Diagnosis.ExitDown },
    };

    [Theory]
    [MemberData(nameof(Outside))]
    public void A_fault_outside_the_engine_is_named_and_never_leads_to_a_restart(string what, ProbeKind[] failing, Diagnosis expected)
    {
        var timeline = new Timeline { World = (kind, at) => at >= 100 && failing.Contains(kind) ? ProbeReply.No : ProbeReply.Yes }.RunUntil(600);

        Assert.True(timeline.Now == expected, $"When {what}, the diagnosis was {timeline.Now}.");
        Assert.DoesNotContain(timeline.Diagnoses, LeadsToARestart);

        // And when it is over, it says so by itself.
        timeline.World = (_, _) => ProbeReply.Yes;
        Assert.Equal(Diagnosis.Online, timeline.RunUntil(700).Now);
    }

    [Theory]
    [InlineData(ProbeKind.ClientProxy)]
    [InlineData(ProbeKind.ExitSelected)]
    [InlineData(ProbeKind.EngineDns)]
    [InlineData(ProbeKind.EngineController)]
    [InlineData(ProbeKind.LinkPrimary)]
    public void One_lost_answer_changes_nothing_but_the_pace(ProbeKind lost)
    {
        var missed = false;
        var timeline = new Timeline();
        timeline.World = (kind, at) =>
        {
            if (kind != lost || at < 100 || missed)
            {
                return ProbeReply.Yes;
            }

            missed = true;
            return ProbeReply.No;
        };
        timeline.RunUntil(300);

        Assert.True(missed);
        Assert.Empty(timeline.ChangesSince(100));

        // It looked at everything at once, and went back to its steady pace as soon as the answers were in:
        // one lost answer costs a round or two of questions, not thirty seconds of them.
        var lostAt = timeline.Asked[lost].First(at => at >= 100);
        var standing = FirstStep.Except([ProbeKind.ExitAny, ProbeKind.DirectEngine]).ToList();
        Assert.All(standing, kind => Assert.Contains(timeline.Asked[kind], at => at >= lostAt && at <= lostAt + 2.5));
        Assert.False(timeline.Watch.IsBursting(S(lostAt + 5)));
        Assert.All(standing.Except([ProbeKind.EngineController]), kind => Assert.InRange(timeline.Asked[kind].Count(at => at >= lostAt && at < lostAt + 30), 1, 5));
    }

    // A burst is for settling something. A probe that loses an answer now and then must not keep the monitor
    // asking everything every two seconds for good.
    [Fact]
    public void A_probe_that_loses_one_answer_in_ten_does_not_keep_the_burst_going()
    {
        var count = 0;
        var timeline = new Timeline();
        timeline.World = (kind, at) => kind == ProbeKind.EngineDns && at >= 100 && ++count % 10 == 0 ? ProbeReply.No : ProbeReply.Yes;
        timeline.RunUntil(1300);

        // Thirteen in ten minutes at its steady pace, and a few more for the rounds the lost answers cost.
        Assert.InRange(timeline.Asked[ProbeKind.ExitSelected].Count(at => at is >= 700 and < 1300), 13, 30);
        Assert.Empty(timeline.ChangesSince(100));
    }

    [Fact]
    public void Two_lost_answers_in_a_row_still_change_nothing()
    {
        var misses = 0;
        var timeline = new Timeline();
        timeline.World = (kind, at) => kind == ProbeKind.ClientTunnel && at >= 100 && misses++ < 2 ? ProbeReply.No : ProbeReply.Yes;

        Assert.Empty(timeline.RunUntil(300).ChangesSince(100));
    }

    // ---- waking and roaming -----------------------------------------------------------------------------------

    [Fact]
    public void After_waking_nothing_is_counted_for_eight_seconds_and_a_network_that_comes_back_in_that_time_was_never_down()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 100 and < 107 && kind != ProbeKind.EngineController ? ProbeReply.No : ProbeReply.Yes }.RunUntil(100);
        timeline.Trigger(Trigger.MachineWoke);
        timeline.RunUntil(300);

        // What was known before the sleep is forgotten, so when the eight seconds are over the probes have to
        // have answered twice since. Until they have, nothing is claimed, and nothing was ever called down.
        Assert.Equal([Diagnosis.Settling, Diagnosis.Unclear, Diagnosis.Online], timeline.ChangesSince(100).Select(change => change.Diagnosis));
        Assert.Equal(100, timeline.ChangesSince(100).First().At);
        Assert.InRange(timeline.Changes[^1].At, 108, 112);
    }

    [Fact]
    public void After_waking_beside_a_network_that_works_it_is_online_when_the_eight_seconds_are_over()
    {
        var timeline = new Timeline().RunUntil(100);
        timeline.Trigger(Trigger.MachineWoke);
        timeline.RunUntil(300);

        Assert.Equal([(100, Diagnosis.Settling), (108, Diagnosis.Online)], timeline.ChangesSince(100));
    }

    // SECURITY INVARIANT: what was seen before the Mac slept, moved to another network, or the monitor itself was
    // held up says nothing about now. Every signal starts from nothing, and no restart follows from a direct
    // path that was last seen up before. The clock the monitor counts by stops in sleep, so without this a
    // reading could be hours old and look fresh.
    [Theory]
    [InlineData(Trigger.MachineWoke)]
    [InlineData(Trigger.MachineNetworkChanged)]
    [InlineData(Trigger.MonitorStalled)]
    public void What_was_known_before_the_world_changed_is_forgotten_and_restarts_nothing(Trigger trigger)
    {
        // Every exit is dead and the direct path answers: exits stalled, rightly. Then the Mac wakes, or roams,
        // where there is no Internet at all.
        var timeline = new Timeline { World = (kind, at) => (at >= 300 && kind == ProbeKind.DirectEngine) || (at >= 100 && EveryExitDead.Contains(kind)) ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);
        Assert.Equal(Diagnosis.ExitsStalled, timeline.Now);

        timeline.Trigger(trigger);
        Assert.All(FirstStep, kind => Assert.True(timeline.Watch.SignalOf(kind).Reading is SignalReading.Unknown or SignalReading.NotAsked, $"{kind} is still {timeline.Watch.SignalOf(kind).Reading}."));
        timeline.RunUntil(400);

        Assert.Empty(timeline.Restarts(since: 300));
        Assert.Equal(Diagnosis.OfflineNoInternet, timeline.Now);
    }

    // A question that was put before the Mac slept and is answered after it woke is about the world before.
    [Fact]
    public void An_answer_to_a_question_put_before_the_world_changed_says_nothing()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        watch.Asked(ProbeKind.ExitSelected, S(100));
        watch.Triggered(Trigger.MachineWoke, S(101));
        watch.Heard(ProbeKind.ExitSelected, ProbeReply.Yes, S(102));
        watch.Asked(ProbeKind.ExitSelected, S(103));
        watch.Heard(ProbeKind.ExitSelected, ProbeReply.Yes, S(104));

        // One answer since the wake, not two: it is not up yet.
        Assert.Equal(SignalReading.Unknown, watch.SignalOf(ProbeKind.ExitSelected).Reading);
        Assert.Equal(S(104), watch.SignalOf(ProbeKind.ExitSelected).HeardAt);
    }

    // Whether a failure counts is judged by when the question was put, not by when the answer came.
    [Fact]
    public void A_question_put_while_settling_is_not_counted_however_late_it_is_answered()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        watch.Triggered(Trigger.MachineWoke, S(100));
        watch.Asked(ProbeKind.ExitSelected, S(107));
        watch.Heard(ProbeKind.ExitSelected, ProbeReply.No, S(112));

        Assert.False(watch.IsSettling(S(112)));
        Assert.False(watch.SignalOf(ProbeKind.ExitSelected).IsFailing);
    }

    // A wake or a change of network does not make a socket on this Mac slow. What is answered here counts at
    // once, and that is what lets an engine that did not survive the sleep be seen without waiting.
    [Fact]
    public void While_settling_what_is_answered_on_this_mac_is_counted()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        watch.Triggered(Trigger.MachineWoke, S(100));
        watch.Asked(ProbeKind.EngineController, S(101));
        watch.Heard(ProbeKind.EngineController, ProbeReply.No, S(101));
        watch.Asked(ProbeKind.LinkPrimary, S(101));
        watch.Heard(ProbeKind.LinkPrimary, ProbeReply.No, S(101));

        Assert.True(watch.IsSettling(S(101)));
        Assert.True(watch.SignalOf(ProbeKind.EngineController).IsFailing);
        Assert.False(watch.SignalOf(ProbeKind.LinkPrimary).IsFailing);
    }

    [Fact]
    public void Roaming_for_under_ten_seconds_restarts_nothing()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 100 and < 109 && kind != ProbeKind.EngineController ? ProbeReply.No : ProbeReply.Yes }.RunUntil(100);
        timeline.Trigger(Trigger.MachineNetworkChanged);
        timeline.RunUntil(300);

        Assert.DoesNotContain(timeline.Diagnoses, LeadsToARestart);
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    // The target: after waking, a hard engine fault is diagnosed within 20 seconds, of which 8 are deliberate.
    [Fact]
    public void An_engine_that_did_not_survive_the_sleep_is_diagnosed_within_twenty_seconds_of_waking()
    {
        var timeline = new Timeline { World = EngineGoneAt(100) }.RunUntil(100);
        timeline.Trigger(Trigger.MachineWoke);
        timeline.RunUntil(200);

        // Its controller is a socket on this Mac, so its silence counts from the moment of waking: ten seconds.
        var found = timeline.Changes.First(change => change.Diagnosis == Diagnosis.EngineDown);
        Assert.InRange(found.At - 100, 10, 20);
        Assert.Equal(Diagnosis.Settling, timeline.ChangesSince(100).First().Diagnosis);
        Assert.DoesNotContain(timeline.ChangesSince(100), change => change.Diagnosis == Diagnosis.Online);
    }

    // An engine that dies takes its tunnel with it, and the network is seen to change. That must not put the
    // diagnosis off: the target for a hard engine fault is fifteen seconds.
    [Fact]
    public void An_engine_that_is_gone_is_diagnosed_within_fifteen_seconds_when_the_network_is_seen_to_change_with_it()
    {
        var timeline = new Timeline { World = EngineGoneAt(100) }.RunUntil(100.5);
        timeline.Trigger(Trigger.MachineNetworkChanged);
        timeline.RunUntil(200);

        Assert.InRange(timeline.Changes.First(change => change.Diagnosis == Diagnosis.EngineDown).At - 100, 10, 15);
    }

    [Fact]
    public void Roaming_for_nine_seconds_restarts_nothing_when_the_change_is_noticed_late()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 107 and < 116 && kind != ProbeKind.EngineController ? ProbeReply.No : ProbeReply.Yes }.RunUntil(111.5);
        timeline.Trigger(Trigger.MachineNetworkChanged);
        timeline.RunUntil(300);

        Assert.Empty(timeline.Restarts());
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    [Fact]
    public void A_tunnel_that_is_back_eleven_seconds_after_waking_restarts_nothing()
    {
        // One answer was lost a second before the Mac woke, and the tunnel is back three seconds after settling.
        var timeline = new Timeline { World = (kind, at) => at is >= 122 and < 134 && kind == ProbeKind.EngineTunnel ? ProbeReply.No : ProbeReply.Yes }.RunUntil(123);
        timeline.Trigger(Trigger.MachineWoke);
        timeline.RunUntil(300);

        Assert.Empty(timeline.Restarts());
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    [Theory]
    [InlineData(Trigger.PassiveTraffic)]
    [InlineData(Trigger.PassiveErrors)]
    public void A_passive_sign_starts_a_burst_and_is_never_evidence(Trigger sign)
    {
        var timeline = new Timeline().RunUntil(100);
        timeline.Trigger(sign);
        timeline.RunUntil(140);

        Assert.Empty(timeline.ChangesSince(100));
        Assert.False(timeline.Watch.IsSettling(TimeSpan.FromSeconds(101)));
        Assert.All(FirstStep.Except([ProbeKind.ExitAny, ProbeKind.DirectEngine]), kind => Assert.Contains(timeline.Asked[kind], at => at is >= 100 and <= 100.5));

        // Everything answered and nothing was the matter, so there was nothing to go on asking about.
        Assert.InRange(timeline.Asked[ProbeKind.ExitSelected].Count(at => at is >= 100 and < 130), 1, 3);
        Assert.Equal(SignalReading.Up, timeline.Watch.SignalOf(ProbeKind.ExitSelected).Reading);
    }

    // A passive sign changes the pace and nothing else: it does not make a silence longer than it was.
    [Fact]
    public void A_controller_that_is_silent_for_nine_seconds_restarts_nothing_whatever_the_pace()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 102 and < 111 && kind == ProbeKind.EngineController ? ProbeReply.No : ProbeReply.Yes }.RunUntil(102.5);
        timeline.Trigger(Trigger.PassiveErrors);
        timeline.RunUntil(300);

        Assert.Empty(timeline.Restarts());
        Assert.True(timeline.Watch.SignalOf(ProbeKind.EngineController).Reading == SignalReading.Up);
    }

    // ---- evidence that has to be current ------------------------------------------------------------------------

    // SECURITY INVARIANT: the direct path justifies a restart only when it was seen up since the fault began. The
    // exit in use is dead, which is told and nothing more. Then the provider goes down: every exit fails, and the
    // direct path, which was up a moment ago, has not been asked since.
    [Fact]
    public void A_provider_outage_while_one_exit_is_dead_restarts_nothing()
    {
        var timeline = new Timeline { World = (kind, at) => (at >= 100 && DeadExit.Contains(kind)) || (at >= 367 && ProviderDown.Contains(kind)) ? ProbeReply.No : ProbeReply.Yes }.RunUntil(367);
        Assert.Equal(Diagnosis.ExitDown, timeline.Now);

        timeline.RunUntil(600);

        Assert.Empty(timeline.Restarts());
        Assert.Equal(Diagnosis.OfflineNoInternet, timeline.Now);
    }

    [Theory]
    [InlineData(ProbeKind.ExitSelected)]
    [InlineData(ProbeKind.ExitAny)]
    [InlineData(ProbeKind.ClientProxy)]
    [InlineData(ProbeKind.ClientTunnel)]
    public void When_something_a_restart_could_follow_from_begins_to_fail_the_direct_path_is_asked_afresh(ProbeKind begins)
    {
        // The exit in use is dead and another works, so the direct path and the other exits are being asked
        // about, and both are up. The request probes are left out, so that each of the four can begin to fail.
        var probes = FirstStep.Except([ProbeKind.ClientProxy, ProbeKind.ClientTunnel]).Append(begins).Distinct();
        var world = (ProbeKind kind, double at) => at >= 100 && kind == ProbeKind.ExitSelected && begins != ProbeKind.ExitSelected ? ProbeReply.No : ProbeReply.Yes;
        var timeline = new Timeline(probes) { World = world }.RunUntil(300);
        var watch = timeline.Watch;
        if (begins == ProbeKind.ExitSelected)
        {
            // For the exits in use to begin to fail, something else has to have brought the direct path in.
            timeline.World = (kind, at) => kind == ProbeKind.EngineDns ? ProbeReply.No : ProbeReply.Yes;
            timeline.RunUntil(330);
        }

        Assert.Equal(SignalReading.Up, watch.SignalOf(ProbeKind.DirectEngine).Reading);

        watch.Asked(begins, S(400));
        watch.Heard(begins, ProbeReply.No, S(400));

        Assert.Equal(SignalReading.Unknown, watch.SignalOf(ProbeKind.DirectEngine).Reading);
        Assert.Contains(ProbeKind.DirectEngine, watch.Due(S(402)));
    }

    // An answer never makes an old reading look fresh. The loop stalls for ten minutes; the first thing heard
    // after it is a failure, and the direct path's "up" from before is not believed for it.
    [Fact]
    public void A_signal_that_has_grown_old_is_not_made_fresh_by_an_answer()
    {
        var timeline = new Timeline { World = (kind, at) => at >= 100 && kind == ProbeKind.EngineDns ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);
        var watch = timeline.Watch;
        Assert.Equal(SignalReading.Up, watch.SignalOf(ProbeKind.DirectEngine).Reading);

        foreach (var kind in watch.Due(S(900)))
        {
            watch.Asked(kind, S(900));
            watch.Heard(kind, ProbeReply.No, S(900));
        }

        watch.Conclude(S(900));

        Assert.NotEqual(SignalReading.Up, DiagnosisRules.DirectPath(watch.EvidenceAt(S(900))));
        Assert.All(FirstStep, kind => Assert.NotEqual(SignalReading.Up, watch.SignalOf(kind).Reading));
    }

    // An engine that came back is another engine. What the one before it answered, or failed to, says nothing
    // about it: least of all that it is without its tunnel.
    [Fact]
    public void An_engine_that_has_come_back_is_not_said_to_be_without_its_tunnel()
    {
        // The engine is gone from 100 to 139, and this tunnel probe sees for itself that the tunnel went with it.
        var timeline = new Timeline
        {
            World = (kind, at) => at < 100 || at >= 139 || kind == ProbeKind.LinkPrimary ? ProbeReply.Yes
                : kind == ProbeKind.EngineTunnel ? ProbeReply.No
                : AskedOfTheEngine.Contains(kind) ? ProbeReply.CouldNotAsk
                : ProbeReply.No,
        }.RunUntil(300);

        Assert.Equal([Diagnosis.EngineDown], timeline.Restarts().Select(change => change.Diagnosis));
        Assert.Empty(timeline.Restarts(since: 139));
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    // Row 4 gives a tunnel ten seconds. A request that does not come back in that time is the tunnel's doing, and
    // is not called a broken path, which would lead to a restart sooner than the tunnel's own row.
    [Fact]
    public void A_tunnel_that_is_lost_for_five_seconds_restarts_nothing()
    {
        var timeline = new Timeline { World = (kind, at) => at is >= 106 and < 111 && kind is ProbeKind.EngineTunnel or ProbeKind.ClientTunnel ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);

        Assert.Empty(timeline.Restarts());
        Assert.Equal(Diagnosis.Online, timeline.Now);
    }

    // ---- with every probe there will be -------------------------------------------------------------------------

    [Fact]
    public void A_sign_in_page_is_named_by_the_monitors_own_check_and_restarts_nothing()
    {
        // The engine's own test of the direct path fails, as it does behind a sign-in page; the monitor's own
        // finds something else answering.
        var timeline = new Timeline(EveryProbe)
        {
            World = (kind, at) => at < 100 ? ProbeReply.Yes
                : kind == ProbeKind.DirectOwn ? ProbeReply.Other
                : ProviderDown.Contains(kind) ? ProbeReply.No
                : ProbeReply.Yes,
        }.RunUntil(300);

        Assert.Equal(Diagnosis.OfflineSignInPage, timeline.Now);
        Assert.Empty(timeline.Restarts());
        Assert.Equal(SignalReading.Intercepted, timeline.Watch.SignalOf(ProbeKind.DirectOwn).Reading);
    }

    [Fact]
    public void The_monitors_own_check_of_the_direct_path_is_asked_only_while_the_engine_cannot_confirm_it()
    {
        var confirmed = new Timeline(EveryProbe) { World = (kind, at) => at >= 100 && kind == ProbeKind.ClientProxy ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);
        var unconfirmed = new Timeline(EveryProbe) { World = (kind, at) => at >= 100 && kind is ProbeKind.ClientProxy or ProbeKind.DirectEngine ? ProbeReply.No : ProbeReply.Yes }.RunUntil(300);

        // While the engine's own test is still making up its mind, the monitor's is asked; once it is up, not.
        Assert.InRange(confirmed.Asked[ProbeKind.DirectOwn].Count, 0, 3);
        Assert.Equal(SignalReading.NotAsked, confirmed.Watch.SignalOf(ProbeKind.DirectOwn).Reading);
        Assert.Equal(Diagnosis.PathBroken, confirmed.Now);

        // An engine whose own connections fail while this Mac's do not: the monitor's check is the one that
        // tells that from an outage.
        Assert.True(unconfirmed.Asked[ProbeKind.DirectOwn].Count > 3);
        Assert.Equal(SignalReading.Up, unconfirmed.Watch.SignalOf(ProbeKind.DirectOwn).Reading);
        Assert.Equal(Diagnosis.PathBroken, unconfirmed.Now);
    }

    [Fact]
    public void An_engine_whose_process_is_gone_is_down_as_soon_as_that_is_settled_and_an_outage_beside_it_changes_nothing()
    {
        var timeline = new Timeline(EveryProbe)
        {
            World = (kind, at) => at < 100 || kind is ProbeKind.LinkPrimary or ProbeKind.GuardEffect ? ProbeReply.Yes
                : kind is ProbeKind.DirectOwn ? ProbeReply.No
                : AskedOfTheEngine.Contains(kind) ? ProbeReply.CouldNotAsk
                : ProbeReply.No,
        }.RunUntil(200);

        Assert.InRange(timeline.Changes.First(change => change.Diagnosis == Diagnosis.EngineDown).At, 100, 106);
        Assert.Equal(Diagnosis.EngineDown, timeline.Now);
    }

    // ---- the pace ---------------------------------------------------------------------------------------------

    // However many reasons there are to ask everything at once, no probe is asked faster than the burst's pace:
    // three failures in a row are never three answers in one second.
    [Fact]
    public void A_probe_that_has_just_failed_is_not_asked_again_at_once()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        watch.Asked(ProbeKind.EngineController, S(100));
        watch.Heard(ProbeKind.EngineController, ProbeReply.No, S(100.05));

        Assert.DoesNotContain(ProbeKind.EngineController, watch.Due(S(100.05)));
        Assert.DoesNotContain(ProbeKind.EngineController, watch.Due(S(101.9)));
        Assert.Contains(ProbeKind.EngineController, watch.Due(S(102)));
    }

    [Fact]
    public void However_the_failures_arrive_a_signal_does_not_fall_in_less_than_two_paces()
    {
        // Each probe's first failure is a reason to ask everything at once, and they come a tenth of a second apart.
        var watch = new Timeline().RunUntil(100).Watch;
        var now = 100.0;
        var fell = new Dictionary<ProbeKind, double>();
        var firstFailed = new Dictionary<ProbeKind, double>();
        for (; now < 110; now += 0.1)
        {
            foreach (var kind in watch.Due(S(now)))
            {
                watch.Asked(kind, S(now));
                watch.Heard(kind, ProbeReply.No, S(now + 0.05));
                firstFailed.TryAdd(kind, now);
                if (watch.SignalOf(kind).Reading == SignalReading.Down)
                {
                    fell.TryAdd(kind, now);
                }
            }

            watch.Conclude(S(now + 0.05));
        }

        Assert.NotEmpty(fell);
        Assert.All(fell, entry => Assert.True(entry.Value - firstFailed[entry.Key] >= 3.9, $"{entry.Key} fell {entry.Value - firstFailed[entry.Key]:0.0} s after its first failure."));
    }

    [Fact]
    public void The_moments_the_probes_start_at_survive_the_first_conclusion()
    {
        var watch = new Watch(WatchRules.Default, FirstStep, kind => TimeSpan.FromSeconds((int)kind));

        Assert.NotNull(watch.Conclude(TimeSpan.Zero));
        Assert.True(watch.IsBursting(TimeSpan.Zero));

        Assert.Empty(watch.Due(TimeSpan.Zero));
        Assert.Equal([ProbeKind.LinkPrimary], watch.Due(S(2)));
    }

    [Fact]
    public void An_answer_nobody_is_waiting_for_is_not_one()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        Assert.Equal(SignalReading.NotAsked, watch.SignalOf(ProbeKind.DirectEngine).Reading);

        // From a probe that is not asked at the moment, and twice from one that is.
        watch.Heard(ProbeKind.DirectEngine, ProbeReply.No, S(100));
        watch.Asked(ProbeKind.ExitSelected, S(100));
        watch.Heard(ProbeKind.ExitSelected, ProbeReply.Yes, S(100));
        watch.Heard(ProbeKind.ExitSelected, ProbeReply.No, S(100));

        Assert.False(watch.IsBursting(S(100)));
        Assert.False(watch.SignalOf(ProbeKind.ExitSelected).IsFailing);
        Assert.Equal(SignalReading.NotAsked, watch.SignalOf(ProbeKind.DirectEngine).Reading);
    }

    [Fact]
    public void A_probe_whose_answer_is_still_out_is_not_due_and_is_not_what_the_monitor_sleeps_until()
    {
        var watch = new Timeline().RunUntil(100).Watch;
        watch.Triggered(Trigger.PassiveErrors, S(100));
        var asked = watch.Due(S(100));
        foreach (var kind in asked)
        {
            watch.Asked(kind, S(100));
        }

        // Nothing has answered yet, and a page may take five seconds.
        Assert.NotEmpty(asked);
        Assert.Empty(watch.Due(S(103)));
        Assert.Equal(TimeSpan.MaxValue, watch.NextDue());

        watch.Heard(ProbeKind.EngineController, ProbeReply.Yes, S(103));
        Assert.Equal(S(102), watch.NextDue());
        Assert.Equal([ProbeKind.EngineController], watch.Due(S(103)));
    }

    // ---- the monitor itself ------------------------------------------------------------------------------------

    // SECURITY INVARIANT: if every probe fails, the ones that ask nothing of the network included, the fault is in
    // the monitor. Nothing is diagnosed, and above all no engine is called down for it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void When_every_probe_fails_at_once_nothing_is_diagnosed(bool everyProbeThereWillBe)
    {
        var timeline = new Timeline(everyProbeThereWillBe ? EveryProbe : FirstStep) { World = (_, at) => at >= 100 ? ProbeReply.No : ProbeReply.Yes }.RunUntil(400);

        Assert.Empty(timeline.Restarts());
        Assert.Equal(Diagnosis.Unclear, timeline.Now);
        Assert.Equal(SignalReading.Down, timeline.Watch.SignalOf(ProbeKind.EngineController).Reading);
        Assert.True(DiagnosisRules.NothingAnswersAtAll(timeline.Watch.EvidenceAt(S(400))));
    }


    // If nothing answers at all, the local probes included, the fault is in the monitor. Nothing is diagnosed.
    [Fact]
    public void A_monitor_that_stops_hearing_says_unclear_and_never_down()
    {
        var timeline = new Timeline { World = (_, at) => at >= 100 ? ProbeReply.CouldNotAsk : ProbeReply.Yes }.RunUntil(400);

        Assert.Equal(Diagnosis.Unclear, timeline.Now);
        Assert.Equal([Diagnosis.Unclear], timeline.ChangesSince(100).Select(change => change.Diagnosis));
        Assert.All(FirstStep.Except([ProbeKind.ExitAny, ProbeKind.DirectEngine]), kind => Assert.Equal(SignalReading.Unknown, timeline.Watch.SignalOf(kind).Reading));
    }

    [Fact]
    public void Every_change_carries_the_evidence_that_gives_the_same_diagnosis_again()
    {
        var timeline = new Timeline { World = EngineGoneAt(100) }.RunUntil(200);

        Assert.True(timeline.Records.Count >= 4);
        Assert.All(timeline.Records, record =>
        {
            Assert.Equal(record.Current, DiagnosisRules.Decide(record.Evidence));
            Assert.Equal(DiagnosisRules.Follows(record.Current), record.Follows);
        });
        Assert.Null(timeline.Records[0].Previous);
        Assert.All(timeline.Records.Zip(timeline.Records.Skip(1)), pair => Assert.Equal(pair.First.Current, pair.Second.Previous));
    }

    [Fact]
    public void What_the_broker_says_is_part_of_the_evidence_once_there_is_a_broker()
    {
        var timeline = new Timeline().RunUntil(60);
        timeline.Watch.NetworkIs(NetworkState.Stopped);

        Assert.Equal(Diagnosis.Stopped, timeline.RunUntil(61).Now);
        Assert.Equal(NetworkState.Stopped, timeline.Records[^1].Evidence.Network);
    }
}
