using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Posture;

/// <summary>The part that waits: when posture is read, with the clock the test moves.</summary>
/// <remarks>
/// The clock is the test's, and the reader waits on it. A test moves it only once the reader has started the
/// wait the move is meant to end, which it asks the clock: never after letting some real time go by. A wait
/// that begins after the clock was moved ends that much later, so a test that only sleeps fails on a machine
/// that is busy. What is waited for here is something the reader does, and the limit on that waiting is only
/// there to end a test that would otherwise never end.
/// </remarks>
public sealed class PostureReaderTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly DateTimeOffset Start = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private WatchedClock _time = new(Start);
    private readonly RecordingLogger<PostureRecord> _recordLog = new();
    private readonly RecordingLogger<PostureReader> _log = new();
    private readonly FakeSource _source = new("kernel", Protection.Gatekeeper);

    private PostureRecord? _record;

    private PostureReader Reader(params FakeSource[] more) => ReaderOf([_source, .. more]);

    private PostureReader ReaderOf(params FakeSource[] sources)
    {
        _record = new PostureRecord(sources, FakeRunningSystem.Verified, _time, _recordLog);
        return new PostureReader(_record, _time, _log);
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
    /// The reader has read that many times and waits for the next reading: its wait of a quarter of an hour is
    /// on the clock, and nothing else is, so whatever the reading put there is over. Only then is the clock moved.
    /// </summary>
    private Task TheReaderWaitsAsync(int read) => UntilAsync(
        () => _source.Asked == read && _time.Waiting(PostureReader.Every) == 1 && _time.Waiting() == 1,
        $"the reader had read {read} time(s) and waited for the next");

    /// <summary>What the clock holds of the reader's, and how often it has read: looked at straight after a move.</summary>
    private (int Waits, int Read) Now() => (_time.Waiting(PostureReader.Every), _source.Asked);

    [Fact]
    public void Posture_is_read_every_fifteen_minutes()
    {
        Assert.Equal(TimeSpan.FromMinutes(15), PostureReader.Every);
    }

    [Fact]
    public async Task It_reads_as_it_starts_and_again_fifteen_minutes_later_and_not_in_between()
    {
        using var stopping = new CancellationTokenSource();

        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        // Through the whole quarter of an hour, a minute at a time, and to the last second of it: the reader's
        // wait is still on the clock, so it has not woken, and nothing was read.
        for (var minute = 1; minute <= 14; minute++)
        {
            _time.Advance(TimeSpan.FromMinutes(1));
            Assert.Equal((1, 1), Now());
        }

        _time.Advance(TimeSpan.FromMinutes(1) - Second);
        Assert.Equal((1, 1), Now());

        _time.Advance(Second);
        await TheReaderWaitsAsync(2);

        // The next one is fifteen minutes after that one.
        _time.Advance(PostureReader.Every - Second);
        Assert.Equal((1, 2), Now());
        _time.Advance(Second);
        await TheReaderWaitsAsync(3);

        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Entries);
        Assert.Empty(_recordLog.Entries);
        Assert.Equal(ReadingState.On, (await _record!.LatestAsync(CancellationToken.None)).Of(Protection.Gatekeeper).State);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Idle costs nothing: between two readings there is one wait on one timer, and no other.
    [Fact]
    public async Task Between_two_readings_it_holds_one_timer_and_wakes_for_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        // What is held is one wait of fifteen minutes and nothing else, so a clock moved by less than that,
        // however often, wakes nothing: after every step that one wait is still there, and nothing was read.
        for (var step = 0; step < 899; step++)
        {
            _time.Advance(Second);
            Assert.Equal((1, 1, 1), (_time.Waiting(), _time.Waiting(PostureReader.Every), _source.Asked));
        }

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // A machine that is slow at exactly the wrong moment: the reader has read, and is held up before its wait
    // is on the clock. A test that moved the clock then would leave the reader waiting for a time that never
    // comes. Here the clock is moved only once the wait is seen on it, so the reading comes when it is due.
    [Fact]
    public async Task A_reader_that_is_slow_to_start_its_wait_is_waited_for_and_reads_when_it_is_due()
    {
        _time = new WatchedClock(Start) { SlowToStart = (PostureReader.Every, TimeSpan.FromMilliseconds(300)) };
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        _time.Advance(PostureReader.Every);
        await TheReaderWaitsAsync(2);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // Moving the clock far ahead in one step is one reading, not one for each quarter of an hour that went by.
    [Fact]
    public async Task A_long_time_gone_by_at_once_is_one_reading()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        // One wait was on the clock, so one wakes; the reader then waits again, having read once more and no more.
        _time.Advance(TimeSpan.FromDays(3));
        await TheReaderWaitsAsync(2);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // SECURITY INVARIANT: a source that fails never stops the reading of posture, and so never the daemon that
    // hosts it. It is not read, the others are, and the next reading comes when it is due and no sooner.
    [Fact]
    public async Task A_source_that_fails_does_not_end_the_run_and_is_asked_again_when_the_next_reading_is_due()
    {
        var broken = new FakeSource("broken", Protection.SystemIntegrityProtection) { Answer = _ => throw new InvalidOperationException("A defect in the source.") };
        using var stopping = new CancellationTokenSource();

        var running = Reader(broken).RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        var first = await _record!.LatestAsync(CancellationToken.None);
        Assert.Equal(NotReadReason.Failed, first.Of(Protection.SystemIntegrityProtection).NotReadBecause);
        Assert.Equal(ReadingState.On, first.Of(Protection.Gatekeeper).State);
        Assert.False(running.IsCompleted);

        _time.Advance(PostureReader.Every - Second);
        Assert.Equal((1, 1), Now());
        Assert.Equal(1, broken.Asked);

        broken.Answer = null;
        _time.Advance(Second);
        await TheReaderWaitsAsync(2);

        Assert.Equal(2, broken.Asked);
        Assert.Equal(ReadingState.On, (await _record.LatestAsync(CancellationToken.None)).Of(Protection.SystemIntegrityProtection).State);
        Assert.False(running.IsCompleted);
        Assert.Single(_recordLog.Entries);
        Assert.Empty(_log.Entries);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // A source that hangs holds up one reading for its deadline, and the run goes on.
    [Fact]
    public async Task A_source_that_hangs_does_not_end_the_run()
    {
        using var release = new ManualResetEventSlim();
        var hung = new FakeSource("hung", Protection.SystemIntegrityProtection) { Answer = _ => { release.Wait(TimeSpan.FromSeconds(60)); return []; } };
        using var stopping = new CancellationTokenSource();

        // The one that hangs is asked first, so its deadline is on the clock before the other is asked at all.
        var running = ReaderOf(hung, _source).RunAsync(stopping.Token);
        await UntilAsync(
            () => hung.Asked == 1 && _source.Asked == 1 && _time.Waiting(PostureRecord.GivenUpAfter) == 1 && _time.Waiting() == 1,
            "both sources were asked and only the deadline of the one that hangs was on the clock");

        _time.Advance(PostureRecord.GivenUpAfter);

        // The wait for the next reading begins when this one ended.
        await TheReaderWaitsAsync(1);
        Assert.Equal(LogLevel.Warning, Assert.Single(_recordLog.Entries).Level);
        Assert.False(running.IsCompleted);

        _time.Advance(PostureReader.Every);
        await TheReaderWaitsAsync(2);
        Assert.Equal(1, hung.Asked);
        Assert.False(running.IsCompleted);

        release.Set();
        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task It_stops_when_it_is_told_to_while_it_waits_and_says_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(running.IsCompletedSuccessfully);
        Assert.Empty(_log.Entries);

        // And a quarter of an hour later, nothing: it is gone, and it left no wait on the clock to wake for.
        await UntilAsync(() => _time.Waiting() == 0, "the reader's wait was off the clock");
        _time.Advance(PostureReader.Every);
        Assert.Equal((0, 1), Now());
    }

    [Fact]
    public async Task Told_to_stop_before_it_started_it_reads_nothing()
    {
        using var stopping = new CancellationTokenSource();
        await stopping.CancelAsync();

        await Reader().RunAsync(stopping.Token).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(0, _source.Asked);
        Assert.Empty(_log.Entries);
    }
}
