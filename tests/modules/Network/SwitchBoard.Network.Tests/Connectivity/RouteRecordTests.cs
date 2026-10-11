using Microsoft.Extensions.Logging;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Tests.Fakes;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>What keeps this Mac's routes, with a source and an engine a test writes: what each rule comes to when it reads.</summary>
public sealed class RouteRecordTests
{
    private static readonly TimeSpan HalfAMinute = TimeSpan.FromSeconds(30);

    /// <summary>Everything a made-up reading can hold that must never be in a log: every address, hardware address, and interface.</summary>
    private static readonly string[] WhatWasRead =
    [
        "192.168", "203.0.113", "198.51.100", "192.0.2", "198.18", "10.8.0", "172.16", "0.0.0.0", "fe80", "2001:db8", "::/0",
        "02:11:22", "44:01", "44:99", "en0", "en5", "utun", "lo0",
    ];

    private readonly WatchedClock _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<RouteRecord> _log = new();
    private readonly FakeRouteSource _source = new(Read(BehindTheTunnel()));
    private readonly FakeEngineFacts _engine = FakeEngineFacts.TunnelOn();

    private RouteRecord Record(IRunningSystem? system = null) => new(_source, system ?? FakeRunningSystem.Verified, _engine, _time, _log);

    // The clock is the test's: a deadline only passes when the test moves it, and the test moves it only once
    // the deadline is on the clock, which it asks the clock. What is waited for here is something the record,
    // the source, or the engine does, never some real time going by: the limit is only there to end a test
    // that would otherwise never end, and no test passes because of it.
    private static async Task UntilAsync(Func<bool> holds)
    {
        for (var waited = 0; !holds() && waited < 60_000; waited += 2)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        Assert.True(holds(), "What was waited for did not happen.");
    }

    private async Task<RouteState> ReadLaterAsync(RouteRecord record, RouteTable table)
    {
        _source.Reading = Read(table);
        _time.Advance(HalfAMinute);
        return await record.RefreshAsync(CancellationToken.None);
    }

    private static RouteCheckNotTold NotTold(RouteState state, RouteCheck check) => Assert.IsType<RouteCheckNotTold>(state.Survey.Of(check));

    // SECURITY INVARIANT: before the first reading the answer says that nothing was read. It is never an answer
    // with nothing in it, which would read as nothing found.
    [Fact]
    public void Before_the_first_reading_every_check_says_that_nothing_was_read()
    {
        var state = Record().Latest;

        Assert.Null(state.AsOf);
        Assert.Empty(state.Survey.Findings);
        Assert.Empty(state.Survey.InOrder);
        Assert.Equal(RouteRules.Checks, state.Survey.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(state.Survey.CannotBeTold, notTold => Assert.Equal(
            (RouteNotToldReason.NotReadYet, "This Mac's routes have not been read yet. The daemon reads them as it starts and then every 30 seconds."),
            (notTold.Reason, notTold.Because)));
        Assert.Null(state.Survey.Gateway);
        Assert.Null(state.Network);
        Assert.Empty(state.Changes);

        // Nothing was read, so nothing was read on a version anybody checked or did not: only what the source
        // lists is said.
        Assert.Equal((null, "macOS 27.0.1"), (state.Verified, state.VerifiedOn));
        Assert.Equal((0, 0), (_source.Asked, _engine.Asked));
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public async Task A_reading_asks_the_source_and_the_engine_once_and_keeps_what_the_rules_make_of_it()
    {
        var record = Record();

        var state = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal((1, 1), (_source.Asked, _engine.Asked));
        Assert.Equal(_time.GetUtcNow(), state.AsOf);
        Assert.Equal((true, "macOS 27.0.1"), (state.Verified, state.VerifiedOn));
        Assert.Same(state, record.Latest);
        Assert.Equal(
            [RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.PushedByNetwork, RouteCheck.OwnRange],
            state.Survey.InOrder.Select(inOrder => inOrder.Check));

        // The network is seen for the first time, which is said, and remembered for the next reading.
        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(state, RouteCheck.Gateway).Reason);
        Assert.Equal(new KnownNetwork(new NetworkIdentity(Address(Router), Range("192.168.20.0/24")), Hardware(RouterAt), _time.GetUtcNow(), Hardware(RouterAt), _time.GetUtcNow()), state.Network);
        Assert.Empty(state.Changes);
        Assert.Empty(_log.Entries);

        var first = state.AsOf;
        var second = await ReadLaterAsync(record, BehindTheTunnel());

        Assert.Equal(first + HalfAMinute, second.AsOf);
        Assert.Empty(second.Survey.CannotBeTold);
        Assert.Equal(
            "The gateway 192.168.20.1 on en0 answers at 02:11:22:33:44:01, as it did when this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z.",
            Assert.IsType<RouteCheckInOrder>(second.Survey.Of(RouteCheck.Gateway)).Seen);
        Assert.Equal((first, second.AsOf), (second.Network!.FirstSeenAt, second.Network.LastSeenAt));
        Assert.Empty(second.Changes);
        Assert.Empty(_log.Entries);
    }

    // A question is answered from what is kept: asking reads nothing, however often it is asked.
    [Fact]
    public async Task What_was_read_is_answered_from_memory()
    {
        var record = Record();
        var state = await record.RefreshAsync(CancellationToken.None);

        for (var asked = 0; asked < 50; asked++)
        {
            Assert.Same(state, record.Latest);
        }

        Assert.Equal((1, 1), (_source.Asked, _engine.Asked));
    }

    // SECURITY INVARIANT: on a version of macOS the source was not verified on, and when the version cannot be
    // told at all, the source is asked all the same and the reading is unverified: a finding stands, with
    // that said in its words, and nothing is in order. What would be in order cannot be told, for a reason of
    // its own.
    [Theory]
    [InlineData("27.0.2", "This was read on macOS 27.0.2, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.")]
    [InlineData("27.1", "This was read on macOS 27.1, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.")]
    [InlineData("28.0", "This was read on macOS 28.0, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.")]
    [InlineData("26.6.2", "This was read on macOS 26.6.2, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.")]
    [InlineData(null, "This was read on a version of macOS that could not be told, and the source of this Mac's routes was verified on macOS 27.0.1.")]
    public async Task On_a_version_the_source_was_not_verified_on_it_is_asked_and_the_reading_is_unverified(string? running, string readOn)
    {
        _source.Reading = Read(BehindTheTunnel(Through("203.0.113.0/24", Router, Link)));
        var record = Record(new FakeRunningSystem(running));

        var state = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(1, _source.Asked);
        Assert.Equal((false, "macOS 27.0.1"), (state.Verified, state.VerifiedOn));
        Assert.Empty(state.Survey.InOrder);

        // The finding is a finding, and says what it was read on.
        var finding = Assert.Single(state.Survey.Findings);
        Assert.Equal(RouteCheck.AroundTunnel, finding.Check);
        Assert.Equal([FoundRoute.Of(Through("203.0.113.0/24", Router, Link))], finding.Routes);
        Assert.EndsWith($"203.0.113.0/24 by en0 through 192.168.20.1. It is for addresses of the Internet, by a link that is no tunnel. {readOn}", finding.Seen, StringComparison.Ordinal);
        Assert.Equal(RouteSeverity.Now, finding.Severity);

        // What would be in order cannot be told, with what was read beside the reason.
        Assert.All(new[] { RouteCheck.TunnelHoldsDefault, RouteCheck.PushedByNetwork, RouteCheck.OwnRange }, check =>
        {
            Assert.Equal(RouteNotToldReason.UnverifiedVersion, NotTold(state, check).Reason);
            Assert.StartsWith($"{readOn} What was read looked in order and is not counted as that: ", NotTold(state, check).Because, StringComparison.Ordinal);
        });
        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(state, RouteCheck.Gateway).Reason);

        // Half a minute on the gateway is where it was, and that is not in order either.
        var second = await ReadLaterAsync(record, BehindTheTunnel(Through("203.0.113.0/24", Router, Link)));
        Assert.Equal(2, _source.Asked);
        Assert.Equal(false, second.Verified);
        Assert.Empty(second.Survey.InOrder);
        Assert.Equal(RouteNotToldReason.UnverifiedVersion, NotTold(second, RouteCheck.Gateway).Reason);

        // That the readings are unverified is said once, with the versions and nothing that was read.
        Assert.Equal(
            running is null
                ? "Which macOS this Mac runs could not be told, and the source of its routes was verified on macOS 27.0.1. Its routes are read all the same, and each reading is unverified: a finding stands, and nothing is counted as in order. This is said once."
                : $"This Mac runs macOS {running}, and the source of its routes was verified on macOS 27.0.1. Its routes are read all the same, and each reading is unverified: a finding stands, and nothing is counted as in order. This is said once.",
            Assert.Single(_log.Entries, entry => entry.Message.Contains("unverified", StringComparison.Ordinal)).Message);
        Assert.All(_log.Entries, entry => Assert.DoesNotContain("OutsideVerifiedBuilds", entry.Message, StringComparison.Ordinal));
    }

    // A source that lists a wider range is verified wherever that range covers.
    [Fact]
    public async Task The_rule_goes_by_what_the_source_states()
    {
        var wider = new FakeRouteSource(Read(BehindTheTunnel())) { VerifiedOn = VerifiedVersions.Of("26", "28") };
        var record = new RouteRecord(wider, new FakeRunningSystem("27.4"), _engine, _time, _log);

        var state = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(1, wider.Asked);
        Assert.Equal((true, "macOS 26 to 28"), (state.Verified, state.VerifiedOn));
        Assert.Equal(4, state.Survey.InOrder.Count());
        Assert.Empty(_log.Entries);
    }

    // A port to the running system that fails has told nothing: the version is then not known, and the
    // reading is unverified, as for any version that could not be told. It is said once.
    [Fact]
    public async Task A_port_to_the_running_system_that_fails_has_told_nothing_and_the_reading_is_unverified()
    {
        var record = Record(new BrokenSystem());

        var state = await record.RefreshAsync(CancellationToken.None);
        _time.Advance(HalfAMinute);
        await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(2, _source.Asked);
        Assert.Equal(false, state.Verified);
        Assert.Empty(state.Survey.InOrder);
        Assert.Equal(RouteNotToldReason.UnverifiedVersion, NotTold(state, RouteCheck.OwnRange).Reason);
        Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Error
            && entry.Message == "Which macOS this Mac runs could not be asked, which is a defect (InvalidOperationException). Each reading of its routes is unverified until it can be. This is said once.");
    }

    // SECURITY INVARIANT: a source that fails leaves every check not told, never in order, and does not stop
    // the record or the reading that follows.
    [Fact]
    public async Task A_source_that_throws_is_not_read_and_the_next_reading_is_taken_all_the_same()
    {
        _source.Answer = () => throw new InvalidOperationException("A defect that names 192.168.20.1 at 02:11:22:33:44:01 on en0.");
        var record = Record();

        var state = await record.RefreshAsync(CancellationToken.None);

        Assert.Empty(state.Survey.InOrder);
        Assert.Empty(state.Survey.Findings);
        Assert.All(state.Survey.CannotBeTold, notTold =>
        {
            Assert.Equal(RouteNotToldReason.Failed, notTold.Reason);
            Assert.EndsWith("Reading it failed in a way that is a defect in SwitchBoard.", notTold.Because, StringComparison.Ordinal);
        });
        Assert.Equal(_time.GetUtcNow(), state.AsOf);

        // Only the kind of failure is written: what an exception says could hold something that was read.
        Assert.Contains(_log.Entries, entry => entry.Level == LogLevel.Error
            && entry.Message == "The source of this Mac's routes failed in a way that is a defect in the source, not an answer (InvalidOperationException).");
        Assert.All(_log.Entries, entry => Assert.Null(entry.Exception));
        Assert.All(_log.Entries, entry => Assert.All(WhatWasRead, read => Assert.DoesNotContain(read, entry.Message, StringComparison.Ordinal)));

        _source.Answer = null;
        var next = await ReadLaterAsync(record, BehindTheTunnel());
        Assert.Equal(2, _source.Asked);
        Assert.Equal(4, next.Survey.InOrder.Count());
    }

    // SECURITY INVARIANT: the source has a deadline. One that hangs is given up on after five seconds, nothing
    // is told for it, and it is not asked again on top of itself for as long as it has not come back.
    [Fact]
    public async Task A_source_that_hangs_is_given_up_on_and_is_not_asked_again_on_top_of_itself()
    {
        Assert.Equal(TimeSpan.FromSeconds(5), RouteRecord.GivenUpAfter);
        using var release = new ManualResetEventSlim();
        _source.Answer = () =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return Read(BehindTheTunnel());
        };
        var record = Record();

        var reading = record.RefreshAsync(CancellationToken.None);

        // The source is out, its deadline is on the clock, and the engine has answered: nothing else is on it.
        await UntilAsync(() => _source.Asked == 1 && _engine.Asked == 1 && _time.Waiting(RouteRecord.GivenUpAfter) == 1 && _time.Waiting() == 1);

        // To the last moment before the deadline it is still waited for.
        _time.Advance(RouteRecord.GivenUpAfter - TimeSpan.FromMilliseconds(1));
        Assert.Equal(1, _time.Waiting(RouteRecord.GivenUpAfter));
        Assert.False(reading.IsCompleted);

        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.Equal(0, _time.Waiting());
        var state = await reading.WaitAsync(TimeSpan.FromSeconds(60));

        Assert.Empty(state.Survey.InOrder);
        Assert.All(state.Survey.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.NoAnswerInTime, notTold.Reason));
        Assert.Equal("This Mac's route table was not read. It did not answer within 5 seconds.", NotTold(state, RouteCheck.AroundTunnel).Because);

        // Half a minute later it has still not come back: it is not asked a second time.
        _time.Advance(HalfAMinute);
        var second = await record.RefreshAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(1, _source.Asked);
        Assert.Equal(
            "This Mac's route table was not read. Its last reading has still not come back, so it is not asked again on top of that one.",
            NotTold(second, RouteCheck.AroundTunnel).Because);

        // Said once for each part of the reading, for the two readings.
        Assert.Equal(3, _log.Entries.Count(entry => entry.Level == LogLevel.Warning && entry.Message.Contains("NoAnswerInTime", StringComparison.Ordinal)));

        // Once it has come back it is asked again, and read. When the thread it hung on is done with it is the
        // runtime's to say and nothing a test can see, so it is not guessed at by letting time go by: a reading
        // is taken each half minute until the record asks the source again, and none of those in between asks it.
        _source.Answer = null;
        release.Set();
        var third = await ReadLaterAsync(record, BehindTheTunnel());
        for (var waited = 0; _source.Asked == 1 && waited < 60_000; waited += 2)
        {
            Assert.Equal(RouteNotToldReason.NoAnswerInTime, NotTold(third, RouteCheck.AroundTunnel).Reason);
            await Task.Delay(TimeSpan.FromMilliseconds(2));
            third = await ReadLaterAsync(record, BehindTheTunnel());
        }

        Assert.Equal(2, _source.Asked);
        Assert.Equal(4, third.Survey.InOrder.Count());
        Assert.Equal(3, _log.Entries.Count(entry => entry.Level == LogLevel.Information && entry.Message.EndsWith("is read again.", StringComparison.Ordinal)));
    }

    // One reading is under way at a time: whoever asks while one is, waits for that one.
    [Fact]
    public async Task Two_who_ask_at_once_share_one_reading()
    {
        using var release = new ManualResetEventSlim();
        _source.Answer = () =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return Read(BehindTheTunnel());
        };
        var record = Record();

        var first = record.RefreshAsync(CancellationToken.None);
        await UntilAsync(() => _source.Asked == 1);
        var second = record.RefreshAsync(CancellationToken.None);
        release.Set();

        Assert.Same(await first.WaitAsync(TimeSpan.FromSeconds(60)), await second.WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.Equal(1, _source.Asked);
    }

    // SECURITY INVARIANT: an engine that could not be asked, failed, or did not answer in time has not said
    // that its tunnel is off. The checks that compare with the tunnel cannot tell, and the rest go on.
    [Theory]
    [InlineData("silent")]
    [InlineData("fails")]
    [InlineData("hangs")]
    [InlineData("hangs and cannot be stopped")]
    public async Task An_engine_that_does_not_say_leaves_the_checks_that_compare_with_its_tunnel_not_told(string how)
    {
        Assert.Equal(TimeSpan.FromSeconds(5), RouteRecord.EngineGivenUpAfter);
        _source.Reading = Read(BehindTheTunnel(Through("203.0.113.0/24", Router, Link)));
        _engine.Facts = null;
        _engine.Answer = how switch
        {
            "fails" => _ => throw new HttpRequestException("The controller did not answer."),
            "hangs" => NeverAnswersAsync,
            "hangs and cannot be stopped" => _ => new TaskCompletionSource<EngineFacts?>().Task,
            _ => null,
        };
        var record = Record();

        var reading = record.RefreshAsync(CancellationToken.None);
        if (how.StartsWith("hangs", StringComparison.Ordinal))
        {
            // The engine is out, and the source has answered. The engine's deadline is one wait on the clock,
            // which tells it to stop and gives up on it at once, and nothing else is on the clock.
            await UntilAsync(() => _engine.Asked == 1 && _source.Asked == 1 && _time.Waiting(RouteRecord.EngineGivenUpAfter) == 1 && _time.Waiting() == 1);

            _time.Advance(RouteRecord.EngineGivenUpAfter - TimeSpan.FromMilliseconds(1));
            Assert.Equal(1, _time.Waiting(RouteRecord.EngineGivenUpAfter));
            Assert.False(reading.IsCompleted);

            // When it passes, that one wait is over, and nothing of the engine's is left on the clock.
            _time.Advance(TimeSpan.FromMilliseconds(1));
            Assert.Equal(0, _time.Waiting());
        }

        var state = await reading.WaitAsync(TimeSpan.FromSeconds(60));

        Assert.Equal(RouteNotToldReason.EngineDidNotSay, NotTold(state, RouteCheck.TunnelHoldsDefault).Reason);
        Assert.Equal(RouteNotToldReason.EngineDidNotSay, NotTold(state, RouteCheck.AroundTunnel).Reason);
        Assert.Equal([RouteCheck.PushedByNetwork, RouteCheck.OwnRange], state.Survey.InOrder.Select(inOrder => inOrder.Check));
        Assert.Empty(state.Survey.Findings);
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public async Task What_the_engine_says_of_its_tunnel_is_what_the_routes_are_compared_with()
    {
        var record = Record();
        _source.Reading = Read(BehindTheTunnel(Through("203.0.113.0/24", Router, Link)));

        _engine.Facts = new EngineFacts(ProxyPort: 7890, TunnelEnabled: false, TunnelDevice: "utun8");
        var off = await record.RefreshAsync(CancellationToken.None);
        Assert.Equal(RouteNotToldReason.DoesNotApply, NotTold(off, RouteCheck.AroundTunnel).Reason);

        _engine.Facts = new EngineFacts(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: "utun8\r\nen0");
        var unnamed = await record.RefreshAsync(CancellationToken.None);
        Assert.Equal(RouteNotToldReason.EngineDidNotSay, NotTold(unnamed, RouteCheck.AroundTunnel).Reason);

        // Another device than the one the routes leave by: then nothing leaves by the tunnel's.
        _engine.Facts = new EngineFacts(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: "utun9");
        var other = await record.RefreshAsync(CancellationToken.None);
        Assert.IsType<RouteFinding>(other.Survey.Of(RouteCheck.TunnelHoldsDefault));

        _engine.Facts = new EngineFacts(ProxyPort: 7890, TunnelEnabled: true, TunnelDevice: "utun8");
        var on = await record.RefreshAsync(CancellationToken.None);
        Assert.IsType<RouteFinding>(on.Survey.Of(RouteCheck.AroundTunnel));
        Assert.IsType<RouteCheckInOrder>(on.Survey.Of(RouteCheck.TunnelHoldsDefault));
    }

    // A change is kept, newest first, and said once: a line when something changed, and none while it stays.
    [Fact]
    public async Task A_change_is_kept_and_is_said_once_when_it_happens()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);
        Assert.Empty(_log.Entries);

        var leaking = await ReadLaterAsync(record, BehindTheTunnel(pushed));

        var appeared = new RouteChange(leaking.AsOf!.Value, RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel, FoundRoute.Of(pushed), null);
        Assert.Equal([appeared], leaking.Changes);
        Assert.Equal(
            [(LogLevel.Warning, "What this Mac's routes show changed at 2026-10-11 08:00:30Z. Appeared: AroundTunnel (1, Now). Went: nothing. The gateway's hardware address changed: no. GET /v1/network/routes says which routes and which gateway.")],
            _log.Entries.Select(entry => (entry.Level, entry.Message)));

        // For as long as it stays, nothing more is said, and nothing more is kept.
        for (var reading = 0; reading < 20; reading++)
        {
            Assert.Equal([appeared], (await ReadLaterAsync(record, BehindTheTunnel(pushed))).Changes);
        }

        Assert.Single(_log.Entries);

        var clean = await ReadLaterAsync(record, BehindTheTunnel());

        Assert.Equal(
            [new RouteChange(clean.AsOf!.Value, RouteChangeKind.FindingWent, RouteCheck.AroundTunnel, FoundRoute.Of(pushed), null), appeared],
            clean.Changes);
        Assert.Equal(
            (LogLevel.Information, "What this Mac's routes show changed at 2026-10-11 08:11:00Z. Appeared: nothing. Went: AroundTunnel (1). The gateway's hardware address changed: no. GET /v1/network/routes says which routes and which gateway."),
            (_log.Entries.Last().Level, _log.Entries.Last().Message));
        Assert.Equal(2, _log.Entries.Count);
    }

    // What appears and is only worth knowing, as an honest network or a second tunnel leaves it, is said without
    // a warning. What matters now is a warning, also when it joins a finding that stood.
    [Fact]
    public async Task What_is_only_worth_knowing_is_said_without_a_warning_and_what_matters_now_with_one()
    {
        var home = Through("10.0.0.0/8", Router, Link);
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);

        var worth = await ReadLaterAsync(record, BehindTheTunnel(home));

        Assert.Equal(RouteSeverity.WorthKnowing, Assert.IsType<RouteFinding>(worth.Survey.Of(RouteCheck.AroundTunnel)).Severity);
        Assert.Equal(
            [(LogLevel.Information, "What this Mac's routes show changed at 2026-10-11 08:00:30Z. Appeared: AroundTunnel (1, WorthKnowing). Went: nothing. The gateway's hardware address changed: no. GET /v1/network/routes says which routes and which gateway.")],
            _log.Entries.Select(entry => (entry.Level, entry.Message)));

        var now = await ReadLaterAsync(record, BehindTheTunnel(home, Through("203.0.113.0/24", Router, Link)));

        Assert.Equal(RouteSeverity.Now, Assert.IsType<RouteFinding>(now.Survey.Of(RouteCheck.AroundTunnel)).Severity);
        Assert.Equal(
            (LogLevel.Warning, "What this Mac's routes show changed at 2026-10-11 08:01:00Z. Appeared: AroundTunnel (1, Now). Went: nothing. The gateway's hardware address changed: no. GET /v1/network/routes says which routes and which gateway."),
            (_log.Entries.Last().Level, _log.Entries.Last().Message));
    }

    [Fact]
    public async Task A_gateway_that_changed_is_kept_with_both_hardware_addresses_and_said_without_either()
    {
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);
        await ReadLaterAsync(record, BehindTheTunnel());

        var spoofed = await ReadLaterAsync(record, Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes()));

        var change = new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt));
        Assert.Equal(change, Assert.IsType<RouteFinding>(spoofed.Survey.Of(RouteCheck.Gateway)).Gateway);
        Assert.Equal(
            [
                new RouteChange(spoofed.AsOf!.Value, RouteChangeKind.FindingAppeared, RouteCheck.Gateway, null, change),
                new RouteChange(spoofed.AsOf.Value, RouteChangeKind.GatewayChanged, RouteCheck.Gateway, null, change),
            ],
            spoofed.Changes);
        Assert.Equal((Hardware(RouterAt), Hardware("02:11:22:33:44:99")), (spoofed.Network!.First, spoofed.Network.Latest));
        Assert.Equal(
            [(LogLevel.Warning, "What this Mac's routes show changed at 2026-10-11 08:01:00Z. Appeared: Gateway (1, Now). Went: nothing. The gateway's hardware address changed: yes. GET /v1/network/routes says which routes and which gateway.")],
            _log.Entries.Select(entry => (entry.Level, entry.Message)));

        // It stays a finding for as long as the gateway answers there, and is not said again.
        var still = await ReadLaterAsync(record, Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes()));
        Assert.IsType<RouteFinding>(still.Survey.Of(RouteCheck.Gateway));
        Assert.Equal(2, still.Changes.Count);
        Assert.Single(_log.Entries);

        // A reading in which macOS holds the address back changes nothing that is remembered: what the network
        // was first seen with and last seen with stay, and neither is replaced by the kernel's stand-in.
        var withheld = await ReadLaterAsync(record, Table(TheLinksRoutes(routerAt: "02:00:00:00:00:00"), TheTunnelsRoutes()));
        Assert.Equal(RouteNotToldReason.Refused, NotTold(withheld, RouteCheck.Gateway).Reason);
        Assert.Null(withheld.Survey.Gateway!.HardwareAddress);
        Assert.Equal((Hardware(RouterAt), Hardware("02:11:22:33:44:99")), (withheld.Network!.First, withheld.Network.Latest));
        Assert.Equal(2, withheld.Changes.Count);
    }

    // Where the kernel hands no neighbour's entry over, the gateway is known by what the system resolved when it
    // configured the link. It is remembered and compared like any other, and what is kept says where it came
    // from. The kernel's own entry is the one that counts as soon as it tells.
    [Fact]
    public async Task A_gateway_known_only_by_what_the_system_resolved_is_remembered_and_a_change_of_it_is_found()
    {
        var record = Record();
        _source.Reading = Read(BehindTheTunnelUntold(), Resolved());

        var first = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(first, RouteCheck.Gateway).Reason);
        Assert.Equal((Hardware(RouterAt), HardwareAddressSource.SystemConfiguration), (first.Survey.Gateway!.HardwareAddress, first.Survey.Gateway.Source));
        Assert.Equal(Hardware(RouterAt), first.Network!.First);

        _time.Advance(HalfAMinute);
        var second = await record.RefreshAsync(CancellationToken.None);

        Assert.StartsWith(
            "The system resolved 02:11:22:33:44:01 for the gateway 192.168.20.1 on en0 when it configured the link, as when this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z.",
            Assert.IsType<RouteCheckInOrder>(second.Survey.Of(RouteCheck.Gateway)).Seen,
            StringComparison.Ordinal);
        Assert.Empty(second.Changes);
        Assert.Empty(_log.Entries);

        _source.Reading = Read(BehindTheTunnelUntold(), Resolved(at: "02:11:22:33:44:99"));
        _time.Advance(HalfAMinute);
        var other = await record.RefreshAsync(CancellationToken.None);

        var change = new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt));
        var finding = Assert.IsType<RouteFinding>(other.Survey.Of(RouteCheck.Gateway));
        Assert.Equal((RouteSeverity.Now, change), (finding.Severity, finding.Gateway));
        Assert.Equal(HardwareAddressSource.SystemConfiguration, other.Survey.Gateway!.Source);
        Assert.Equal(
            [
                new RouteChange(other.AsOf!.Value, RouteChangeKind.FindingAppeared, RouteCheck.Gateway, null, change),
                new RouteChange(other.AsOf.Value, RouteChangeKind.GatewayChanged, RouteCheck.Gateway, null, change),
            ],
            other.Changes);
        Assert.Equal((Hardware(RouterAt), Hardware("02:11:22:33:44:99")), (other.Network!.First, other.Network.Latest));
        Assert.Equal(
            [(LogLevel.Warning, "What this Mac's routes show changed at 2026-10-11 08:01:00Z. Appeared: Gateway (1, Now). Went: nothing. The gateway's hardware address changed: yes. GET /v1/network/routes says which routes and which gateway.")],
            _log.Entries.Select(entry => (entry.Level, entry.Message)));

        // The kernel hands the gateway's entry over after all: it is the one that is seen, whatever the system resolved.
        _source.Reading = Read(BehindTheTunnel(), Resolved(at: "02:11:22:33:44:99"));
        _time.Advance(HalfAMinute);
        var told = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal((Hardware(RouterAt), HardwareAddressSource.KernelNeighbourEntry), (told.Survey.Gateway!.HardwareAddress, told.Survey.Gateway.Source));
        Assert.IsType<RouteCheckInOrder>(told.Survey.Of(RouteCheck.Gateway));

        // A reading in which neither tells changes nothing that is remembered, and no check is in order by it.
        _source.Reading = Read(BehindTheTunnelUntold(), Observed<RouterSaid>.Not(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."));
        _time.Advance(HalfAMinute);
        var neither = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(RouteNotToldReason.NoNeighbourEntry, NotTold(neither, RouteCheck.Gateway).Reason);
        Assert.Equal((null, null), (neither.Survey.Gateway!.HardwareAddress, neither.Survey.Gateway.Source));
        Assert.Equal((Hardware(RouterAt), Hardware(RouterAt)), (neither.Network!.First, neither.Network.Latest));
        Assert.Equal(
            (LogLevel.Warning, "This Mac's router as the system resolved it was not read: Refused. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes."),
            (_log.Entries.Last().Level, _log.Entries.Last().Message));
        Assert.All(_log.Entries, entry => Assert.All(WhatWasRead, read => Assert.DoesNotContain(read, entry.Message, StringComparison.OrdinalIgnoreCase)));
    }

    // SECURITY INVARIANT: no address, no hardware address, and no name of an interface is ever in a log line,
    // whatever is read and however it changes. A line says that something changed, which check, and when.
    [Fact]
    public async Task Nothing_that_was_read_is_ever_in_a_log_line()
    {
        var record = Record();
        RouteTable[] tables =
        [
            BehindTheTunnel(),
            BehindTheTunnel(Through("203.0.113.0/24", Router, Link), DirectlyOn("198.51.100.0/24", Link)),
            Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes(), [Through("192.0.2.0/24", "10.8.0.1", "utun5"), Through("::/0", "fe80::1", Link)]),
            Table(TheLinksRoutes()),
            Table(TheLinksRoutes(), TheTunnelsRoutes(ipv6: true), [Through("2001:db8:5::/48", "fe80::1", "en5")]),
            BehindTheTunnel(),
        ];

        foreach (var table in tables)
        {
            _source.Reading = Read(table, LeaseWith(121, ("203.0.113.0/24", Router), ("198.51.100.0/24", null)));
            _time.Advance(HalfAMinute);
            await record.RefreshAsync(CancellationToken.None);
        }

        _source.Reading = new RouteReading(
            Observed<RouteTable>.Not(RouteNotToldReason.NotUnderstood, "It holds a route by 192.168.20.1 on en0."),
            Observed<Lease>.Not(RouteNotToldReason.Refused, "A reason that names 02:11:22:33:44:01."),
            Observed<RouterSaid>.Not(RouteNotToldReason.TooMuch, "A reason that names 02:11:22:33:44:99 on en5."));
        _time.Advance(HalfAMinute);
        await record.RefreshAsync(CancellationToken.None);

        Assert.True(_log.Entries.Count >= 7, $"Only {_log.Entries.Count} lines were written: the changes were not said.");
        Assert.Contains(_log.Entries, entry => entry.Message.Contains(
            "Appeared: TunnelHoldsDefault (1, Now), AroundTunnel (1, WorthKnowing), Gateway (1, Now). Went: AroundTunnel (1), OwnRange (1). The gateway's hardware address changed: yes.",
            StringComparison.Ordinal));
        Assert.All(_log.Entries, entry =>
        {
            Assert.Null(entry.Exception);
            Assert.All(WhatWasRead, read => Assert.DoesNotContain(read, entry.Message, StringComparison.OrdinalIgnoreCase));
        });

        // The answer is where they are: what is kept does name them.
        Assert.Contains(record.Latest.Changes, change => change.Route?.Destination == Range("203.0.113.0/24"));
    }

    // SECURITY INVARIANT: what is kept has a cap. However much changes, the newest 200 changes are kept and no
    // more, and the oldest go first.
    [Fact]
    public async Task The_newest_two_hundred_changes_are_kept_and_no_more()
    {
        Assert.Equal(200, RouteConsts.MostChanges);
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);

        // Each reading swaps eleven routes for eleven others: twenty-two changes every half minute.
        RouteState state = record.Latest;
        for (var reading = 1; reading <= 30; reading++)
        {
            var routes = Enumerable.Range(0, 11).Select(index => Through($"203.{reading}.{index}.0/24", Router, Link)).ToArray();
            state = await ReadLaterAsync(record, BehindTheTunnel(routes));
            Assert.True(state.Changes.Count <= RouteConsts.MostChanges);
        }

        Assert.Equal(RouteConsts.MostChanges, state.Changes.Count);

        // Newest first: the latest reading's are at the front, and the first readings' are gone.
        Assert.All(state.Changes.Take(22), change => Assert.Equal(state.AsOf, change.At));
        Assert.Equal(state.Changes.OrderByDescending(change => change.At).Select(change => change.At), state.Changes.Select(change => change.At));
        Assert.DoesNotContain(state.Changes, change => change.Route!.Destination == Range("203.1.0.0/24"));
        Assert.Contains(state.Changes, change => change.Kind == RouteChangeKind.FindingAppeared && change.Route!.Destination == Range("203.30.10.0/24"));
    }

    // SECURITY INVARIANT: the networks that are remembered have a cap. A Mac that is shown more networks than
    // that remembers the latest of them, and meets the first again as one it never saw.
    [Fact]
    public async Task No_more_networks_are_remembered_than_the_cap()
    {
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);
        Assert.IsType<RouteCheckInOrder>((await ReadLaterAsync(record, BehindTheTunnel())).Survey.Of(RouteCheck.Gateway));

        for (var number = 0; number < RouteConsts.MostNetworksRemembered; number++)
        {
            var router = $"10.20.{number}.1";
            var elsewhere = Table(
                [Through("0.0.0.0/0", router, Link), DirectlyOn($"10.20.{number}.0/24", Link), Neighbour(router, Link, RouterAt)],
                TheTunnelsRoutes());
            Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(await ReadLaterAsync(record, elsewhere), RouteCheck.Gateway).Reason);
        }

        // Back on the first network, with another machine answering for its gateway: it is no longer known.
        var back = await ReadLaterAsync(record, Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes()));

        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(back, RouteCheck.Gateway).Reason);
        Assert.DoesNotContain(back.Changes, change => change.Kind == RouteChangeKind.GatewayChanged);
    }

    // SECURITY INVARIANT: a reading that could not be taken is not the moment a finding went. What a check last
    // told stays in place, so nothing is said to have gone, or to have appeared a second time.
    [Fact]
    public async Task A_reading_that_fails_between_two_that_show_the_same_changes_nothing()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var record = Record();
        _source.Reading = Read(BehindTheTunnel(pushed));
        await record.RefreshAsync(CancellationToken.None);
        Assert.Single(record.Latest.Changes);

        _source.Reading = RouteReading.NotRead(RouteNotToldReason.Failed, "The call failed (error 5).");
        _time.Advance(HalfAMinute);
        var failed = await record.RefreshAsync(CancellationToken.None);

        Assert.Empty(failed.Survey.Findings);
        Assert.Empty(failed.Survey.InOrder);
        Assert.Single(failed.Changes);

        var again = await ReadLaterAsync(record, BehindTheTunnel(pushed));

        Assert.IsType<RouteFinding>(again.Survey.Of(RouteCheck.AroundTunnel));
        Assert.Single(again.Changes);

        // What is wrong with the source is said once, and that it is read again is said once.
        Assert.Equal(
            [
                "What this Mac's routes show changed at 2026-10-11 08:00:00Z. Appeared: AroundTunnel (1, Now). Went: nothing. The gateway's hardware address changed: no. GET /v1/network/routes says which routes and which gateway.",
                "This Mac's route table was not read: Failed. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's lease of the primary link was not read: Failed. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's router as the system resolved it was not read: Failed. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's route table is read again.",
                "This Mac's lease of the primary link is read again.",
                "This Mac's router as the system resolved it is read again.",
            ],
            _log.Entries.Select(entry => entry.Message));
    }

    // SECURITY INVARIANT: a defect in judging what was read never leaves an older answer standing as if it were
    // now. Every check says that it could not tell, as of this reading, and the record goes on.
    [Fact]
    public async Task A_reading_that_cannot_be_judged_leaves_every_check_not_told_and_no_older_answer_standing()
    {
        var record = Record();
        var good = await record.RefreshAsync(CancellationToken.None);
        Assert.Equal(4, good.Survey.InOrder.Count());

        // A source that answers with nothing, and one whose answer has a part that is nothing: both defects.
        _source.Answer = () => null!;
        _time.Advance(HalfAMinute);
        var nothing = await record.RefreshAsync(CancellationToken.None);
        Assert.All(nothing.Survey.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.Failed, notTold.Reason));
        Assert.Equal(5, nothing.Survey.CannotBeTold.Count());

        _source.Answer = () => new RouteReading(null!, null!, null!);
        for (var reading = 0; reading < 3; reading++)
        {
            _time.Advance(HalfAMinute);
            var broken = await record.RefreshAsync(CancellationToken.None);

            Assert.Equal(_time.GetUtcNow(), broken.AsOf);
            Assert.Empty(broken.Survey.InOrder);
            Assert.Empty(broken.Survey.Findings);
            Assert.All(broken.Survey.CannotBeTold, notTold => Assert.Equal(
                (RouteNotToldReason.Failed, "What was read could not be judged, in a way that is a defect in SwitchBoard."),
                (notTold.Reason, notTold.Because)));
            Assert.Same(broken, record.Latest);
        }

        // Said once, with the kind of failure and nothing else.
        Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Error && entry.Message.StartsWith("What this Mac's routes show could not be judged", StringComparison.Ordinal));
        Assert.All(_log.Entries, entry => Assert.Null(entry.Exception));

        _source.Answer = null;
        var next = await ReadLaterAsync(record, BehindTheTunnel());
        Assert.Equal(5, next.Survey.InOrder.Count());
    }

    // Whoever asked may stop waiting. The reading goes on to its end, for the next who asks.
    [Fact]
    public async Task A_caller_that_gives_up_does_not_stop_the_reading()
    {
        using var release = new ManualResetEventSlim();
        using var cancellation = new CancellationTokenSource();
        _source.Answer = () =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return Read(BehindTheTunnel());
        };
        var record = Record();

        var asked = record.RefreshAsync(cancellation.Token);
        await UntilAsync(() => _source.Asked == 1);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => asked);

        release.Set();
        await UntilAsync(() => record.Latest.AsOf is not null);
        Assert.Equal(4, record.Latest.Survey.InOrder.Count());
    }

    private static async Task<EngineFacts?> NeverAnswersAsync(CancellationToken stopped)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, stopped);
        return null;
    }

    private sealed class BrokenSystem : IRunningSystem
    {
        public MacOSVersion? Version() => throw new InvalidOperationException("A defect in the port.");
    }
}
