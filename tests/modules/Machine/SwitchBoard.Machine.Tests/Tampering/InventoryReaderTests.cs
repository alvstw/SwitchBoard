using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>When the watched sets are read again, on a clock the test moves, and that the reading never approves.</summary>
public sealed class InventoryReaderTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly DateTimeOffset Start = new(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);

    private readonly WatchedClock _time = new(Start);
    private readonly RecordingLogger<InventoryRecord> _recordLog = new();
    private readonly RecordingLogger<InventoryReader> _log = new();
    private readonly FakeSetSource _source = new(WatchedSet.LaunchItems, MadeUp.LaunchItem("com.example.agent"));

    private InventoryRecord? _record;

    private InventoryReader Reader()
    {
        _record = new InventoryRecord([_source], FakeRunningSystem.Verified, _time, _recordLog);
        return new InventoryReader(_record, _time, _log);
    }

    private static async Task UntilAsync(Func<bool> holds, string what)
    {
        for (var waited = 0; !holds() && waited < 60_000; waited += 2)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        Assert.True(holds(), $"It never came about that {what}.");
    }

    private Task TheReaderWaitsAsync(int read) => UntilAsync(
        () => _source.Asked == read && _time.Waiting(InventoryReader.Every) == 1 && _time.Waiting() == 1,
        $"the reader had read {read} time(s) and waited for the next");

    [Fact]
    public void The_watched_sets_are_read_every_fifteen_minutes() => Assert.Equal(TimeSpan.FromMinutes(15), InventoryReader.Every);

    [Fact]
    public async Task It_reads_as_it_starts_and_again_fifteen_minutes_later_and_not_in_between()
    {
        using var stopping = new CancellationTokenSource();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        _time.Advance(InventoryReader.Every - Second);
        Assert.Equal(1, _source.Asked);

        _time.Advance(Second);
        await TheReaderWaitsAsync(2);

        Assert.False(running.IsCompleted);
        Assert.Empty(_log.Entries);
        Assert.Empty(_recordLog.Entries);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    // SECURITY INVARIANT: nothing approves but a person, not even the first time. The reading on the clock reads,
    // keeps what it read, and leaves every set it read not approved.
    [Fact]
    public async Task Reading_on_the_clock_approves_nothing()
    {
        using var stopping = new CancellationTokenSource();
        var store = new FakeBaselineRepository();
        var running = Reader().RunAsync(stopping.Token);
        await TheReaderWaitsAsync(1);

        var answer = (await GetTamperingHandler.Handle(new GetTampering(), _record!, store, CancellationToken.None)).Value;

        Assert.Null(answer.ApprovedAt);
        Assert.Equal(SetState.NotApproved, answer.Sets.Single(set => set.Set == WatchedSet.LaunchItems).State);
        Assert.Equal(0, store.Writes);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }
}
