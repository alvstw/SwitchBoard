using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>What keeps the watched sets, with sources a test writes: what each rule comes to when a source is asked.</summary>
public sealed class InventoryRecordTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Tick = TimeSpan.FromMilliseconds(1);

    // How long a test waits for what it is testing before it fails. Only a test that would never end waits so long.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);
    private static readonly DateTimeOffset Start = new(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);

    private readonly RecordingLogger<InventoryRecord> _log = new();

    private WatchedClock _time = new(Start);

    private InventoryRecord Record(IRunningSystem system, params IWatchedSetSource[] sources) => new(sources, system, _time, _log);

    private InventoryRecord Record(params IWatchedSetSource[] sources) => Record(FakeRunningSystem.Verified, sources);

    // A source whose first reading is held until the test releases it: a reading under way, for as long as a test
    // needs one. Every later reading answers at once.
    private static FakeSetSource HeldTheFirstTime(ManualResetEventSlim release, params Member[] members)
    {
        var source = new FakeSetSource(WatchedSet.LaunchItems, members);
        source.Answer = at =>
        {
            var held = source.Members;
            if (source.Asked == 1 && !release.Wait(Limit))
            {
                throw new TimeoutException("The test never released the reading it held.");
            }

            return SetReading.Of(WatchedSet.LaunchItems, held, source.Source, at, "Made up.");
        };
        return source;
    }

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
        Assert.Equal(2, (await fresh).Value.Of(WatchedSet.LaunchItems).Members.Count);
        Assert.Equal(2, source.Asked);
        Assert.Same((await fresh).Value, await record.LatestAsync(CancellationToken.None));
    }

    // SECURITY INVARIANT: whoever asks for a fresh reading waits for the reading under way at most, and then for
    // the next, which everyone who asked before it began shares: a burst costs two readings, not one for each who
    // asked. Past the most that may wait, whoever asks is refused at once, and is told why.
    [Fact]
    public async Task A_burst_of_fresh_readings_shares_the_next_reading_and_past_the_most_that_may_wait_is_refused()
    {
        using var release = new ManualResetEventSlim();
        var source = HeldTheFirstTime(release, MadeUp.Member("a"));
        var record = Record(source);

        var underWay = record.ReadAfreshAsync(CancellationToken.None);
        await source.AskedFor(1).WaitAsync(Limit);
        source.Members = [MadeUp.Member("a"), MadeUp.Member("b")];
        var waiting = Enumerable.Range(0, InventoryRecord.MostWaitingAfresh).Select(_ => record.ReadAfreshAsync(CancellationToken.None)).ToList();
        var past = record.ReadAfreshAsync(CancellationToken.None);
        var refusedAtOnce = past.IsCompleted;
        release.Set();

        Assert.True(refusedAtOnce);
        Assert.Equal(InventoryRecord.MostWaitingAfresh, Assert.IsType<TooManyWaitingForAReadingError>((await past).Error).Most);
        Assert.Single((await underWay.WaitAsync(Limit)).Value.Of(WatchedSet.LaunchItems).Members);
        var fresh = await Task.WhenAll(waiting).WaitAsync(Limit);
        Assert.All(fresh, shared => Assert.Same(fresh[0].Value, shared.Value));
        Assert.Equal(2, fresh[0].Value.Of(WatchedSet.LaunchItems).Members.Count);
        Assert.Equal(2, source.Asked);
    }

    // A fresh reading is begun for those who wait for it. One whose every caller went away while it waited is not
    // begun at all: nothing is read for nobody.
    [Fact]
    public async Task A_fresh_reading_that_everyone_who_asked_for_has_stopped_waiting_for_is_never_begun()
    {
        using var release = new ManualResetEventSlim();
        var source = HeldTheFirstTime(release, MadeUp.Member("a"));
        var record = Record(source);

        var underWay = record.ReadAfreshAsync(CancellationToken.None);
        await source.AskedFor(1).WaitAsync(Limit);
        using var goesAway = new CancellationTokenSource();
        var gone = record.ReadAfreshAsync(goesAway.Token);
        await goesAway.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => gone.WaitAsync(Limit));
        release.Set();
        await underWay.WaitAsync(Limit);

        // Nothing was under way when this asked, so its reading is its own, and the second the source was asked.
        Assert.True((await record.ReadAfreshAsync(CancellationToken.None).WaitAsync(Limit)).IsSuccess);
        Assert.Equal(2, source.Asked);
    }

    // The reading on the clock is never put behind those who wait for a fresh one: it joins the reading under way,
    // and is answered when that ends, whatever waits or is refused behind it.
    [Fact]
    public async Task The_reading_on_the_clock_joins_the_reading_under_way_and_waits_for_none_behind_it()
    {
        using var release = new ManualResetEventSlim();
        var source = HeldTheFirstTime(release, MadeUp.Member("a"));
        var record = Record(source);

        var underWay = record.ReadAfreshAsync(CancellationToken.None);
        await source.AskedFor(1).WaitAsync(Limit);
        var waiting = Enumerable.Range(0, InventoryRecord.MostWaitingAfresh + 1).Select(_ => record.ReadAfreshAsync(CancellationToken.None)).ToList();
        var onTheClock = record.ReadNowAsync(CancellationToken.None);
        release.Set();

        Assert.Same((await underWay.WaitAsync(Limit)).Value, await onTheClock.WaitAsync(Limit));
        await Task.WhenAll(waiting).WaitAsync(Limit);
        Assert.Equal(2, source.Asked);

        var next = await record.ReadNowAsync(CancellationToken.None).WaitAsync(Limit);
        Assert.Equal(3, source.Asked);
        Assert.Same(next, await record.LatestAsync(CancellationToken.None));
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

    // A machine that is slow at exactly the wrong moment: the reading is held up before its deadline is on the
    // clock. A test that moved the clock then would leave the reading waiting for a time that never comes.
    [Fact]
    public async Task A_source_that_hangs_is_given_up_on_at_its_deadline_and_is_not_asked_again_while_it_is_out()
    {
        _time = new WatchedClock(Start) { SlowToStart = (InventoryRecord.GivenUpAfter, TimeSpan.FromMilliseconds(300)) };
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
        var record = Record(sound, hung);

        var reading = record.ReadNowAsync(CancellationToken.None);
        await UntilAsync(() => hung.Asked == 1 && sound.Asked == 1 && _time.Waiting(InventoryRecord.GivenUpAfter) == 1 && _time.Waiting() == 1);

        _time.Advance(InventoryRecord.GivenUpAfter - Second);
        Assert.Equal(1, _time.Waiting(InventoryRecord.GivenUpAfter));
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
    public void The_most_that_may_wait_for_a_fresh_reading_is_eight() => Assert.Equal(8, InventoryRecord.MostWaitingAfresh);

    // SECURITY INVARIANT: the reading's deadline covers the version of macOS as well as every source. A version
    // read that hangs costs the reading its five seconds and no more: every set is read, and is unverified, since
    // which macOS it was read on was not told. The call still out is not made again on top of itself.
    [Fact]
    public async Task A_version_read_that_hangs_is_given_up_on_at_the_readings_deadline_and_every_set_is_unverified()
    {
        using var release = new ManualResetEventSlim();
        var system = new FakeRunningSystem("27.0.1")
        {
            Answer = () =>
            {
                release.Wait(TimeSpan.FromSeconds(60));
                return MacOSVersion.Create("27.0.1").Value;
            },
        };
        var source = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"));
        var record = Record(system, source);

        var reading = record.ReadNowAsync(CancellationToken.None);
        await UntilAsync(() => system.Asked == 1 && source.Asked == 1 && _time.Waiting(InventoryRecord.GivenUpAfter) == 1 && _time.Waiting() == 1);

        _time.Advance(InventoryRecord.GivenUpAfter - Tick);
        Assert.Equal(1, _time.Waiting(InventoryRecord.GivenUpAfter));
        Assert.False(reading.IsCompleted);

        _time.Advance(Tick);
        var inventory = await reading.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.False(inventory.RunningOn.HasValue);
        var read = inventory.Of(WatchedSet.LaunchItems);
        Assert.True(read.IsRead);
        Assert.False(read.Verified);
        Assert.Single(read.Members);

        var next = await record.ReadNowAsync(CancellationToken.None);
        Assert.Equal(1, system.Asked);
        Assert.False(next.RunningOn.HasValue);

        // Once it has come back it is asked again, and what it answers is taken.
        release.Set();
        var afterwards = next;
        for (var waited = 0; !afterwards.RunningOn.HasValue && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
            afterwards = await record.ReadNowAsync(CancellationToken.None);
        }

        Assert.Equal("27.0.1", afterwards.RunningOn.Value.ToString());
        Assert.True(afterwards.Of(WatchedSet.LaunchItems).Verified);
        Assert.Equal(2, system.Asked);

        // Each is said once: that the version did not come back, and that the set was read where it could not be told.
        Assert.Equal(2, _log.Entries.Count);
        Assert.All(_log.Entries, entry => Assert.Equal((LogLevel.Warning, (Exception?)null), (entry.Level, entry.Exception)));
        Assert.Single(_log.Entries, entry => entry.Message.Contains("within 5 seconds", StringComparison.Ordinal));
    }

    // What macOS says of itself is asked through a port, and a port that fails has told nothing. What it threw is
    // not logged, as a source's is not: it is said by its kind, once, until it answers again.
    [Fact]
    public async Task A_version_read_that_throws_leaves_every_set_unverified_and_is_logged_once_by_its_kind()
    {
        var system = new FakeRunningSystem("27.0.1") { Answer = () => throw new IOException("/private/var/db/com.example.secret could not be read") };
        var source = new FakeSetSource(WatchedSet.LaunchItems, MadeUp.Member("a"));
        var record = Record(system, source);

        var inventory = await record.ReadNowAsync(CancellationToken.None);
        await record.ReadNowAsync(CancellationToken.None);

        Assert.Equal(2, system.Asked);
        Assert.False(inventory.RunningOn.HasValue);
        Assert.True(inventory.Of(WatchedSet.LaunchItems).IsRead);
        Assert.False(inventory.Of(WatchedSet.LaunchItems).Verified);

        var (_, line, exception) = Assert.Single(_log.Entries, entry => entry.Level == LogLevel.Error);
        Assert.Null(exception);
        Assert.Contains("IOException", line, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", line, StringComparison.Ordinal);
    }

    // What a source says of itself is taken once, as the program is put together. A reading asks it for its set and
    // for nothing else, and that under the deadline: what it says of itself after cannot hold a reading up, fail
    // it, or change what the set is taken with.
    [Fact]
    public async Task What_a_source_says_of_itself_is_taken_once_as_the_program_is_put_together()
    {
        var source = new SaysItselfOnce(WatchedSet.LaunchItems);
        var record = Record(source);
        source.Refuses = true;

        var inventory = await record.ReadNowAsync(CancellationToken.None);

        var read = inventory.Of(WatchedSet.LaunchItems);
        Assert.True(read.IsRead);
        Assert.True(read.Verified);
        Assert.Single(read.Members);
        Assert.Empty(_log.Entries);
    }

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

    /// <summary>A source that says what it is as the program is put together, and refuses to say it again when told to.</summary>
    private sealed class SaysItselfOnce(WatchedSet set) : IWatchedSetSource
    {
        public bool Refuses { get; set; }

        public string Name => Said("a source that says itself once");

        public WatchedSet Set => Said(set);

        public string Source => Said($"fake:{set}");

        public VerifiedVersions VerifiedOn => Said(VerifiedVersions.Of("27.0.1", "27.0.1"));

        public SetReading Read(DateTimeOffset at) => SetReading.Of(set, [MadeUp.Member("a")], $"fake:{set}", at, "Made up.");

        private T Said<T>(T value) => Refuses ? throw new InvalidOperationException("It was asked again what it is.") : value;
    }
}
