using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>What keeps the watched sets, with sources a test writes: what each rule comes to when a source is asked.</summary>
public sealed class InventoryRecordTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 12, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<InventoryRecord> _log = new();

    private InventoryRecord Record(IRunningSystem system, params IWatchedSetSource[] sources) => new(sources, system, _time, _log);

    private InventoryRecord Record(params IWatchedSetSource[] sources) => Record(FakeRunningSystem.Verified, sources);

    private static async Task UntilAsync(Func<bool> holds)
    {
        for (var waited = 0; !holds() && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        Assert.True(holds(), "What was waited for did not happen.");
    }

    [Fact]
    public async Task A_reading_asks_every_source_once_and_keeps_what_they_answer()
    {
        var launchItems = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.LaunchItem("com.example.agent"));
        var extensions = new FakeSetSource(WatchedSet.SystemExtensions);
        var record = Record(launchItems, extensions);

        var inventory = await record.ReadNowAsync(CancellationToken.None);

        Assert.Equal(_time.GetUtcNow(), inventory.AsOf);
        Assert.Equal("27.0.1", inventory.RunningOn.Value.ToString());
        Assert.Single(inventory.Of(WatchedSet.LaunchItems).Members);
        Assert.True(inventory.Of(WatchedSet.LaunchItems).Verified);
        Assert.True(inventory.Of(WatchedSet.SystemExtensions).IsRead);
        Assert.Equal(NotReadReason.NoSource, inventory.Of(WatchedSet.TrustedCertificates).NotReadBecause);
        Assert.Equal((1, 1), (launchItems.Asked, extensions.Asked));
        Assert.Same(inventory, await record.LatestAsync(CancellationToken.None));
        Assert.Empty(_log.Entries);
    }

    [Fact]
    public async Task What_was_read_is_answered_from_memory_and_only_a_record_that_has_read_nothing_reads_first()
    {
        var source = new FakeSetSource(WatchedSet.LaunchItems);
        var record = Record(source);

        var first = await record.LatestAsync(CancellationToken.None);
        Assert.Same(first, await record.LatestAsync(CancellationToken.None));
        Assert.Equal(1, source.Asked);

        var again = await record.ReadNowAsync(CancellationToken.None);
        Assert.NotSame(first, again);
        Assert.Same(again, await record.LatestAsync(CancellationToken.None));
        Assert.Equal(2, source.Asked);
    }

    // A fresh reading begins after it is asked for. A set that changed after a reading under way had read it is
    // read as it is now: the reading under way is waited for, and is not taken for the fresh one.
    [Fact]
    public async Task A_fresh_reading_begins_after_it_is_asked_for_and_never_joins_one_under_way()
    {
        using var release = new ManualResetEventSlim();
        var read = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var source = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"));
        source.Answer = at =>
        {
            var members = source.Members;
            if (source.Asked == 1)
            {
                read.SetResult();
                release.Wait(TimeSpan.FromSeconds(30));
            }

            return SetReading.Of(WatchedSet.LaunchItems, members, source.Source, at, "Made up.");
        };
        var record = Record(source);

        // The reading under way has read the set, and has not yet answered.
        var underWay = record.ReadNowAsync(CancellationToken.None);
        await read.Task.WaitAsync(TimeSpan.FromSeconds(30));
        source.Members = [MadeUp.Member("a"), MadeUp.Member("b")];
        var fresh = record.ReadAfreshAsync(CancellationToken.None);
        release.Set();

        Assert.Single((await underWay).Of(WatchedSet.LaunchItems).Members);
        Assert.Equal(2, (await fresh).Of(WatchedSet.LaunchItems).Members.Count);
        Assert.Equal(2, source.Asked);
        Assert.Same(await fresh, await record.LatestAsync(CancellationToken.None));
    }

    // SECURITY INVARIANT: a source is asked on every version of macOS, and what it reads where it was not
    // verified is marked unverified and never stands as approved. It is said once.
    [Theory]
    [InlineData("27.1")]
    [InlineData(null)]
    public async Task A_source_is_asked_on_a_version_it_was_not_verified_on_and_what_it_reads_is_unverified(string? running)
    {
        var source = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"));
        var record = Record(new FakeRunningSystem(running), source);

        var inventory = await record.ReadNowAsync(CancellationToken.None);
        await record.ReadNowAsync(CancellationToken.None);

        Assert.Equal(2, source.Asked);
        Assert.False(inventory.Of(WatchedSet.LaunchItems).Verified);
        Assert.Single(inventory.Of(WatchedSet.LaunchItems).Members);
        var (level, _, _) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Warning, level);
    }

    // SECURITY INVARIANT: a source that fails leaves its set not read, holding nothing it held before. What it
    // threw is not logged: it may name what the source was reading.
    [Fact]
    public async Task A_source_that_throws_is_not_read_its_failure_is_logged_by_its_kind_and_the_others_are_read()
    {
        var failing = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"));
        var sound = new FakeSetSource(WatchedSet.SystemExtensions);
        var record = Record(failing, sound);
        Assert.True((await record.ReadNowAsync(CancellationToken.None)).Of(WatchedSet.LaunchItems).IsRead);

        failing.Answer = _ => throw new IOException("/Library/LaunchDaemons/com.example.secret.plist could not be opened");
        var inventory = await record.ReadNowAsync(CancellationToken.None);
        await record.ReadNowAsync(CancellationToken.None);

        var unread = inventory.Of(WatchedSet.LaunchItems);
        Assert.Equal((NotReadReason.Failed, 0), (unread.NotReadBecause, unread.Members.Count));
        Assert.Equal("fake:LaunchItems", unread.Source);
        Assert.True(inventory.Of(WatchedSet.SystemExtensions).IsRead);

        var (level, line, exception) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Error, level);
        Assert.Null(exception);
        Assert.Contains("IOException", line, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_source_that_answers_for_another_set_than_its_own_is_not_read()
    {
        var confused = new FakeSetSource(WatchedSet.LaunchItems)
        {
            Answer = at => SetReading.Of(WatchedSet.TrustedCertificates, [MadeUp.Member("a")], "fake", at, "Wrong set."),
        };

        var inventory = await Record(confused).ReadNowAsync(CancellationToken.None);

        Assert.Equal(NotReadReason.Failed, inventory.Of(WatchedSet.LaunchItems).NotReadBecause);
        Assert.Equal(NotReadReason.NoSource, inventory.Of(WatchedSet.TrustedCertificates).NotReadBecause);
    }

    [Fact]
    public async Task A_source_that_hangs_is_given_up_on_at_its_deadline_and_is_not_asked_again_while_it_is_out()
    {
        using var release = new ManualResetEventSlim();
        var hung = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"))
        {
            Answer = at =>
            {
                release.Wait(TimeSpan.FromSeconds(60));
                return SetReading.Of(WatchedSet.LaunchItems, [MadeUp.Member("late")], "fake", at, "Late.");
            },
        };
        var sound = new FakeSetSource(WatchedSet.SystemExtensions);
        var record = Record(hung, sound);

        var reading = record.ReadNowAsync(CancellationToken.None);
        await UntilAsync(() => hung.Asked == 1 && sound.Asked == 1);

        _time.Advance(InventoryRecord.GivenUpAfter - Second);
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        Assert.False(reading.IsCompleted);

        _time.Advance(Second);
        var inventory = await reading.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(NotReadReason.NoAnswerInTime, inventory.Of(WatchedSet.LaunchItems).NotReadBecause);
        Assert.Equal("It did not answer within 5 seconds.", inventory.Of(WatchedSet.LaunchItems).Detail);
        Assert.True(inventory.Of(WatchedSet.SystemExtensions).IsRead);

        var next = await record.ReadNowAsync(CancellationToken.None);
        Assert.Equal(1, hung.Asked);
        Assert.Equal("Its last reading has still not come back, so it is not asked again on top of that one.", next.Of(WatchedSet.LaunchItems).Detail);

        hung.Answer = null;
        release.Set();
        var afterwards = next;
        for (var waited = 0; !afterwards.Of(WatchedSet.LaunchItems).IsRead && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
            afterwards = await record.ReadNowAsync(CancellationToken.None);
        }

        // What it answered late was never taken.
        Assert.Equal(["a"], afterwards.Of(WatchedSet.LaunchItems).Members.Select(member => member.Identity.Value));
    }

    [Fact]
    public void The_deadline_of_a_source_is_five_seconds() => Assert.Equal(TimeSpan.FromSeconds(5), InventoryRecord.GivenUpAfter);

    [Fact]
    public void Two_sources_for_one_set_and_a_source_for_no_set_are_refused_when_the_program_is_put_together()
    {
        Assert.Throws<InvalidOperationException>(() => Record(new FakeSetSource(WatchedSet.LaunchItems), new FakeSetSource(WatchedSet.LaunchItems)));
        Assert.Throws<InvalidOperationException>(() => Record(new FakeSetSource((WatchedSet)99)));
    }

    [Fact]
    public async Task Those_who_ask_while_the_sets_are_being_read_wait_for_that_one_reading()
    {
        using var release = new ManualResetEventSlim();
        var slow = new FakeSetSource(WatchedSet.LaunchItems)
        {
            Answer = at =>
            {
                release.Wait(TimeSpan.FromSeconds(30));
                return SetReading.Of(WatchedSet.LaunchItems, [], "fake", at, "Read.");
            },
        };
        var record = Record(slow);

        var first = record.ReadNowAsync(CancellationToken.None);
        await UntilAsync(() => slow.Asked == 1);
        var second = record.ReadNowAsync(CancellationToken.None);
        release.Set();

        Assert.Same(await first, await second);
        Assert.Equal(1, slow.Asked);
    }
}
