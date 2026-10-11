using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Tests.Fakes;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>The part that waits: when this Mac's routes are read, with the clock the test moves.</summary>
/// <remarks>
/// The clock is the test's, and the reader waits on it. A test moves it only once the reader has started the
/// wait the move is meant to end, which it asks the clock: never after letting some real time go by. A wait
/// that begins after the clock was moved ends that much later, so a test that only sleeps fails on a machine
/// that is busy. Nothing here depends on how fast the machine is: what is waited for is something the reader
/// does, and the limit on that waiting is only there to end a test that would otherwise never end.
/// </remarks>
public sealed class RouteReaderTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly DateTimeOffset Start = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private readonly RecordingLogger<RouteRecord> _recordLog = new();
    private readonly RecordingLogger<RouteReader> _log = new();
    private readonly FakeRouteSource _source = new(Read(BehindTheTunnel()));
    private readonly FakeEngineFacts _engine = FakeEngineFacts.TunnelOn();

    private WatchedClock _time = new(Start);
    private RouteRecord? _record;

    private RouteReader Reader()
    {
        _record = new RouteRecord(_source, FakeRunningSystem.Verified, _engine, _time, _recordLog);
        return new RouteReader(_record, _time, _log);
    }

    private static async Task UntilAsync(Func<bool> holds, string what)
    {
        for (var waited = 0; !holds() && waited < 60_000; waited += 2)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        Assert.True(holds(), $"It never came about that {what}.");
    }

    /// <summary>
    /// The reader has kept a reading as of that moment and waits for the next: its wait of half a minute is on
    /// the clock, and nothing else is, so whatever the reading put there is over. Only then is the clock moved.
    /// </summary>
    private Task TheReaderWaitsAsync(DateTimeOffset asOf) => UntilAsync(
        () => _record!.Latest.AsOf == asOf && _time.Waiting(RouteReader.Every) == 1 && _time.Waiting() == 1,
        $"the reader kept a reading as of {asOf:u} and waited for the next");

    [Fact]
    public void This_macs_routes_are_read_every_thirty_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(30), RouteReader.Every);
        Assert.Equal(30, RouteConsts.ReadEverySeconds);

        // The three numbers are kept apart: a reading that is given up on is long over when the next is due.
        Assert.True(RouteRecord.GivenUpAfter < RouteReader.Every / 2);
        Assert.True(RouteRecord.EngineGivenUpAfter < RouteReader.Every / 2);
    }

    [Fact]
    public async Task It_reads_as_it_starts_and_again_thirty_seconds_later_and_not_in_between()
    {
        using var stopping = new CancellationTokenSource();

        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(Start);
        Assert.Equal(1, _source.Asked);

        // Through the whole half minute, a second at a time, to the last second of it: the reader's wait is
        // still on the clock, so it has not woken, and nothing was read.
        for (var second = 1; second <= 29; second++)
        {
            _time.Advance(Second);
            Assert.Equal((1, 1), (_time.Waiting(RouteReader.Every), _source.Asked));
        }

        _time.Advance(Second);
        await TheReaderWaitsAsync(Start + RouteReader.Every);
        Assert.Equal(2, _source.Asked);

        // The next one is thirty seconds after that one.
        _time.Advance(RouteReader.Every - Second);
        Assert.Equal((1, 2), (_time.Waiting(RouteReader.Every), _source.Asked));
        _time.Advance(Second);
        await TheReaderWaitsAsync(Start + (2 * RouteReader.Every));
        Assert.Equal(3, _source.Asked);

        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Entries);
        Assert.Empty(_recordLog.Entries);
        Assert.IsType<RouteCheckInOrder>(_record!.Latest.Survey.Of(RouteCheck.Gateway));
        Assert.Equal(3, _engine.Asked);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // Idle costs nothing: between two readings there is one wait on one timer, and no other.
    [Fact]
    public async Task Between_two_readings_it_holds_one_timer_and_wakes_for_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(Start);

        Assert.Equal((1, 1), (_time.Waiting(), _time.Waiting(RouteReader.Every)));

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(0, _time.Waiting());
    }

    // Moving the clock far ahead in one step is one reading, not one for each half minute that went by.
    [Fact]
    public async Task A_long_time_gone_by_at_once_is_one_reading()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(Start);

        _time.Advance(TimeSpan.FromDays(3));
        await TheReaderWaitsAsync(Start + TimeSpan.FromDays(3));

        Assert.Equal(2, _source.Asked);
        Assert.Equal(1, _time.Waiting(RouteReader.Every));

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // What a test waits for is the reader starting its wait, not time going by. A reader that is held up for a
    // long while just before it starts to wait, as on a machine that is busy at the wrong moment, changes
    // nothing: the clock is not moved until the wait is on it. A test that slept for a moment and then moved
    // the clock failed here, with the reading it expected never taken.
    [Fact]
    public async Task A_reader_that_is_slow_to_start_its_wait_is_waited_for_and_reads_when_it_is_due()
    {
        _time = new WatchedClock(Start) { SlowToStart = (RouteReader.Every, TimeSpan.FromMilliseconds(300)) };
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);

        await TheReaderWaitsAsync(Start);
        _time.Advance(TimeSpan.FromDays(3));
        await TheReaderWaitsAsync(Start + TimeSpan.FromDays(3));
        _time.Advance(RouteReader.Every);
        await TheReaderWaitsAsync(Start + TimeSpan.FromDays(3) + RouteReader.Every);

        Assert.Equal(3, _source.Asked);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // SECURITY INVARIANT: a source that fails never stops the reading of this Mac's routes, and so never the
    // daemon that hosts it. Nothing is told for that reading, and the next comes when it is due and no sooner.
    [Fact]
    public async Task A_source_that_fails_does_not_end_the_run_and_is_asked_again_when_the_next_reading_is_due()
    {
        _source.Answer = () => throw new InvalidOperationException("A defect in the source.");
        using var stopping = new CancellationTokenSource();

        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(Start);

        Assert.Equal(1, _source.Asked);
        Assert.All(_record!.Latest.Survey.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.Failed, notTold.Reason));
        Assert.Equal(5, _record.Latest.Survey.CannotBeTold.Count());
        Assert.False(running.IsCompleted);

        _time.Advance(RouteReader.Every - Second);
        Assert.Equal((1, 1), (_time.Waiting(RouteReader.Every), _source.Asked));

        _source.Answer = null;
        _time.Advance(Second);
        await TheReaderWaitsAsync(Start + RouteReader.Every);

        Assert.Equal(2, _source.Asked);
        Assert.Equal(4, _record.Latest.Survey.InOrder.Count());
        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Entries);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // A source that hangs holds up one reading for its deadline, is not asked again on top of itself, and the
    // run goes on.
    [Fact]
    public async Task A_source_that_hangs_does_not_end_the_run_and_is_not_asked_on_top_of_itself()
    {
        using var release = new ManualResetEventSlim();
        _source.Answer = () =>
        {
            release.Wait(TimeSpan.FromSeconds(120));
            return Read(BehindTheTunnel());
        };
        using var stopping = new CancellationTokenSource();

        var running = Reader().RunAsync(stopping.Token);

        // The engine is asked once the source's deadline is on the clock, and has answered: what is left on
        // the clock is that deadline and nothing else.
        await UntilAsync(
            () => _engine.Asked == 1 && _time.Waiting(RouteRecord.GivenUpAfter) == 1 && _time.Waiting() == 1,
            "the source's deadline was the one thing on the clock");
        Assert.Null(_record!.Latest.AsOf);

        _time.Advance(RouteRecord.GivenUpAfter);
        await TheReaderWaitsAsync(Start);

        Assert.Equal(RouteNotToldReason.NoAnswerInTime, Assert.IsType<RouteCheckNotTold>(_record.Latest.Survey.Of(RouteCheck.AroundTunnel)).Reason);
        Assert.False(running.IsCompleted);

        // The wait for the next reading begins when this one ended. Then it is due, and the source is still out.
        _time.Advance(RouteReader.Every);
        await TheReaderWaitsAsync(Start + RouteRecord.GivenUpAfter + RouteReader.Every);

        Assert.Equal(1, _source.Asked);
        Assert.Equal(2, _engine.Asked);
        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Entries);

        release.Set();
        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task It_stops_when_it_is_told_to_while_it_waits_and_says_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(Start);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(60));

        Assert.True(running.IsCompletedSuccessfully);
        Assert.Empty(_log.Entries);

        // It is gone: nothing of it is left on the clock, so half a minute later nothing is read.
        Assert.Equal(0, _time.Waiting());
        _time.Advance(RouteReader.Every);
        Assert.Equal(1, _source.Asked);
        Assert.Equal(Start, _record!.Latest.AsOf);
    }

    [Fact]
    public async Task Told_to_stop_before_it_started_it_reads_nothing()
    {
        using var stopping = new CancellationTokenSource();
        await stopping.CancelAsync();

        await Reader().RunAsync(stopping.Token).WaitAsync(TimeSpan.FromSeconds(60));

        Assert.Equal(0, _source.Asked);
        Assert.Empty(_log.Entries);
        Assert.Null(_record!.Latest.AsOf);
        Assert.Equal(0, _time.Waiting());
    }
}
