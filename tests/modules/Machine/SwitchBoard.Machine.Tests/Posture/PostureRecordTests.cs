using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Posture;

/// <summary>What keeps posture, with sources a test writes: what each rule comes to when a source is asked.</summary>
public sealed class PostureRecordTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<PostureRecord> _log = new();

    private PostureRecord Record(IRunningSystem system, params IProtectionSource[] sources) => new(sources, system, _time, _log);

    private PostureRecord Record(params IProtectionSource[] sources) => Record(FakeRunningSystem.Verified, sources);

    // The clock is the test's: a deadline only passes when the test moves it. What follows a move runs on
    // whichever thread the timer hands it to, so it is waited for.
    private static async Task UntilAsync(Func<bool> holds)
    {
        for (var waited = 0; !holds() && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        Assert.True(holds(), "What was waited for did not happen.");
    }

    [Fact]
    public async Task A_reading_of_posture_asks_every_source_once_and_keeps_what_they_answer()
    {
        var kernel = new FakeSource("kernel", Protection.SystemIntegrityProtection, Protection.Gatekeeper);
        var bundles = new FakeSource("bundles", Protection.MalwareDefinitions);
        var record = Record(kernel, bundles);

        var posture = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(_time.GetUtcNow(), posture.AsOf);
        Assert.Equal(ReadingState.On, posture.Of(Protection.SystemIntegrityProtection).State);
        Assert.Equal("fake:kernel", posture.Of(Protection.Gatekeeper).Source);
        Assert.Equal(ReadingState.Version, posture.Of(Protection.MalwareDefinitions).State);
        Assert.Equal(NotReadReason.NoSource, posture.Of(Protection.RemoteLogin).NotReadBecause);
        Assert.Equal((1, 1), (kernel.Asked, bundles.Asked));
        Assert.Same(posture, await record.LatestAsync(CancellationToken.None));
        Assert.Empty(_log.Entries);
    }

    // Asked for the latest, a record that has read answers from memory: no source is asked for a question.
    [Fact]
    public async Task What_was_read_is_answered_from_memory_and_only_a_record_that_has_read_nothing_reads_first()
    {
        var source = new FakeSource("kernel", Protection.Gatekeeper);
        var record = Record(source);

        var first = await record.LatestAsync(CancellationToken.None);
        Assert.Equal(1, source.Asked);

        for (var asked = 0; asked < 50; asked++)
        {
            Assert.Same(first, await record.LatestAsync(CancellationToken.None));
        }

        Assert.Equal(1, source.Asked);
    }

    // SECURITY INVARIANT: a source is asked on every version of macOS, and a reading is verified only on a
    // version its source was verified on. On another it is asked all the same, and what it answers is marked
    // unverified, says so, and never stands protected. Nothing gives the reason that said it was not asked.
    [Theory]
    [InlineData("27.0.2")]
    [InlineData("27.1")]
    [InlineData("28.0")]
    [InlineData("26.6.2")]
    public async Task A_source_is_asked_on_a_version_it_was_not_verified_on_and_what_it_answers_is_unverified(string running)
    {
        var unverified = new FakeSource("kernel", Protection.SystemIntegrityProtection, Protection.Gatekeeper);
        var wider = new FakeSource("wider", Protection.SealedSystemVolume) { VerifiedOn = VerifiedVersions.Of("26", "28") };
        var record = Record(new FakeRunningSystem(running), unverified, wider);

        var posture = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(1, unverified.Asked);
        Assert.All(new[] { Protection.SystemIntegrityProtection, Protection.Gatekeeper }, protection =>
        {
            var reading = posture.Of(protection);
            Assert.Equal(ReadingState.On, reading.State);
            Assert.False(reading.Verified);
            Assert.Equal("macOS 27.0.1", reading.VerifiedOn!.ToString());
            Assert.Equal(ReadingStanding.Unverified, reading.Standing);
            Assert.Null(reading.NotReadBecause);
            Assert.Equal($"Read on macOS {running}, which its source was not verified on: it was verified on macOS 27.0.1. A made-up answer.", reading.Detail);
            Assert.Equal("fake:kernel", reading.Source);
        });

        // The rule is each source's own: what one that was verified here answers is verified.
        Assert.Equal(1, wider.Asked);
        var sealedVolume = posture.Of(Protection.SealedSystemVolume);
        Assert.Equal((true, ReadingStanding.Protected, "A made-up answer."), (sealedVolume.Verified, sealedVolume.Standing, sealedVolume.Detail));
        Assert.Equal((1, 2), (posture.Count(ReadingStanding.Protected), posture.Count(ReadingStanding.Unverified)));
        Assert.DoesNotContain(posture.Readings, reading => reading.NotReadBecause == NotReadReason.OutsideVerifiedBuilds);

        // It is said once, however often posture is read, and the source is asked each time.
        await record.RefreshAsync(CancellationToken.None);
        var (level, line, _) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal("The source of posture 'kernel' was verified on macOS 27.0.1, and this Mac runs another version or did not say which. It is asked all the same, and what it answers is marked unverified and is never counted as protected.", line);
        Assert.Equal(2, unverified.Asked);
    }

    // SECURITY INVARIANT: a version that could not be told is not taken for one a source was verified on. The
    // source is asked, and what it answers is unverified, however wide the range it was verified on.
    [Fact]
    public async Task A_source_is_asked_when_the_version_of_macOS_could_not_be_told_and_what_it_answers_is_unverified()
    {
        var source = new FakeSource("kernel", Protection.Gatekeeper) { VerifiedOn = VerifiedVersions.Of("1", "9999") };
        var record = Record(new FakeRunningSystem(version: null), source);

        var reading = (await record.RefreshAsync(CancellationToken.None)).Of(Protection.Gatekeeper);

        Assert.Equal(1, source.Asked);
        Assert.Equal((ReadingState.On, false, ReadingStanding.Unverified), (reading.State, reading.Verified, reading.Standing));
        Assert.Equal("Read on a macOS whose version could not be told. Its source was verified on macOS 1 to 9999, and not on this. A made-up answer.", reading.Detail);
    }

    [Fact]
    public async Task A_port_to_the_running_system_that_fails_has_told_no_version_and_what_is_read_is_unverified()
    {
        var source = new FakeSource("kernel", Protection.Gatekeeper);
        var record = Record(new BrokenSystem(), source);

        var reading = (await record.RefreshAsync(CancellationToken.None)).Of(Protection.Gatekeeper);

        Assert.Equal(1, source.Asked);
        Assert.Equal((ReadingState.On, false, ReadingStanding.Unverified), (reading.State, reading.Verified, reading.Standing));
        Assert.Contains(_log.Entries, entry => entry.Level == LogLevel.Error && entry.Exception is InvalidOperationException);
    }

    // What a source could not read on a version nobody verified is not read, with the reason, and carries the
    // mark: a source that fails there, hangs there, or answers for what is not its own is no more believed.
    [Fact]
    public async Task What_is_not_read_on_a_version_nobody_verified_is_not_read_with_its_reason_and_carries_the_mark()
    {
        var failing = new FakeSource("failing", Protection.SystemIntegrityProtection) { Answer = _ => throw new InvalidOperationException("A defect in the source.") };
        var refused = new FakeSource("refused", Protection.Gatekeeper)
        {
            Answer = at => [Reading.NotRead(Protection.Gatekeeper, NotReadReason.NotThere, "fake:refused", at, "This version of macOS has nothing of that name to ask.")],
        };
        var record = Record(new FakeRunningSystem("28.0"), failing, refused);

        var posture = await record.RefreshAsync(CancellationToken.None);

        var integrity = posture.Of(Protection.SystemIntegrityProtection);
        Assert.Equal((ReadingState.NotRead, NotReadReason.Failed, ReadingStanding.NotRead, false), (integrity.State, integrity.NotReadBecause, integrity.Standing, integrity.Verified));
        Assert.Equal("macOS 27.0.1", integrity.VerifiedOn!.ToString());
        var gatekeeper = posture.Of(Protection.Gatekeeper);
        Assert.Equal((ReadingState.NotRead, NotReadReason.NotThere, ReadingStanding.NotRead, false), (gatekeeper.State, gatekeeper.NotReadBecause, gatekeeper.Standing, gatekeeper.Verified));
        Assert.Equal("This version of macOS has nothing of that name to ask.", gatekeeper.Detail);

        // What nothing reads has no source to have been verified anywhere.
        var updates = posture.Of(Protection.AutomaticUpdateCheck);
        Assert.Equal((NotReadReason.NoSource, false), (updates.NotReadBecause, updates.Verified));
        Assert.Null(updates.VerifiedOn);
    }

    // On a version its source was verified on, every reading is verified, the ones that were not read as well.
    [Fact]
    public async Task On_a_version_a_source_was_verified_on_everything_it_answers_is_verified()
    {
        var kernel = new FakeSource("kernel", Protection.SystemIntegrityProtection, Protection.Gatekeeper);
        var failing = new FakeSource("failing", Protection.SealedSystemVolume) { Answer = _ => throw new InvalidOperationException("A defect in the source.") };
        var record = Record(kernel, failing);

        var posture = await record.RefreshAsync(CancellationToken.None);

        Assert.All(new[] { Protection.SystemIntegrityProtection, Protection.Gatekeeper, Protection.SealedSystemVolume }, protection =>
        {
            Assert.True(posture.Of(protection).Verified);
            Assert.Equal("macOS 27.0.1", posture.Of(protection).VerifiedOn!.ToString());
        });
        Assert.Equal(ReadingStanding.Protected, posture.Of(Protection.Gatekeeper).Standing);
        Assert.DoesNotContain(_log.Entries, entry => entry.Level == LogLevel.Warning);
    }

    // SECURITY INVARIANT: a source that fails leaves what it answers for not read, never on or off, and does
    // not stop the others or the reading of posture.
    [Fact]
    public async Task A_source_that_throws_is_not_read_and_the_others_are()
    {
        var defect = new InvalidOperationException("A defect in the source.");
        var broken = new FakeSource("broken", Protection.SystemIntegrityProtection, Protection.SealedSystemVolume) { Answer = _ => throw defect };
        var sound = new FakeSource("sound", Protection.Gatekeeper);
        var record = Record(broken, sound);

        var posture = await record.RefreshAsync(CancellationToken.None);

        Assert.All(new[] { Protection.SystemIntegrityProtection, Protection.SealedSystemVolume }, protection =>
        {
            Assert.Equal(ReadingState.NotRead, posture.Of(protection).State);
            Assert.Equal(NotReadReason.Failed, posture.Of(protection).NotReadBecause);
            Assert.Equal(ReadingStanding.NotRead, posture.Of(protection).Standing);
        });
        Assert.Equal(ReadingState.On, posture.Of(Protection.Gatekeeper).State);

        var (level, line, exception) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Error, level);
        Assert.Same(defect, exception);
        Assert.Contains("'broken'", line, StringComparison.Ordinal);

        // What is wrong with a source is said once, until it answers again, and then once more if it fails again.
        await record.RefreshAsync(CancellationToken.None);
        Assert.Single(_log.Entries);

        broken.Answer = null;
        Assert.Equal(ReadingState.On, (await record.RefreshAsync(CancellationToken.None)).Of(Protection.SystemIntegrityProtection).State);
        broken.Answer = _ => throw defect;
        await record.RefreshAsync(CancellationToken.None);
        Assert.Equal(2, _log.Entries.Count);
    }

    // What a source read before does not stand in for what it cannot read now.
    [Fact]
    public async Task A_source_that_answered_before_and_fails_now_is_not_read_now()
    {
        var source = new FakeSource("kernel", Protection.Gatekeeper);
        var record = Record(source);
        Assert.Equal(ReadingState.On, (await record.RefreshAsync(CancellationToken.None)).Of(Protection.Gatekeeper).State);

        source.Answer = _ => throw new IOException("Gone.");
        var after = await record.RefreshAsync(CancellationToken.None);

        Assert.Equal(ReadingState.NotRead, after.Of(Protection.Gatekeeper).State);
        Assert.Equal(ReadingState.NotRead, (await record.LatestAsync(CancellationToken.None)).Of(Protection.Gatekeeper).State);
    }

    // SECURITY INVARIANT: every source has a deadline. One that hangs is given up on, what it answers for is
    // not read, and the others are read all the same.
    [Fact]
    public async Task A_source_that_hangs_is_given_up_on_at_its_deadline_and_the_others_are_read()
    {
        using var release = new ManualResetEventSlim();
        var hung = new FakeSource("hung", Protection.SystemIntegrityProtection)
        {
            Answer = at =>
            {
                release.Wait(TimeSpan.FromSeconds(60));
                return [Reading.Switched(Protection.SystemIntegrityProtection, on: true, "fake:hung", at, "Late.")];
            },
        };
        var sound = new FakeSource("sound", Protection.Gatekeeper);
        var record = Record(hung, sound);

        var reading = record.RefreshAsync(CancellationToken.None);
        await UntilAsync(() => hung.Asked == 1 && sound.Asked == 1);

        // To the last moment before the deadline it is waited for.
        _time.Advance(PostureRecord.GivenUpAfter - Second);
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        Assert.False(reading.IsCompleted);

        _time.Advance(Second);
        var posture = await reading.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(ReadingState.NotRead, posture.Of(Protection.SystemIntegrityProtection).State);
        Assert.Equal(NotReadReason.NoAnswerInTime, posture.Of(Protection.SystemIntegrityProtection).NotReadBecause);
        Assert.Equal("It did not answer within 5 seconds.", posture.Of(Protection.SystemIntegrityProtection).Detail);
        Assert.Equal(ReadingState.On, posture.Of(Protection.Gatekeeper).State);
        var (level, line, _) = Assert.Single(_log.Entries);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal("The source of posture 'hung' did not come back within 5 seconds and was given up on. This is said once, until it answers again.", line);

        // While it is still out it is not asked again on top of itself, so it holds one thread and no more.
        var next = await record.RefreshAsync(CancellationToken.None);
        Assert.Equal(1, hung.Asked);
        Assert.Equal(2, sound.Asked);
        Assert.Equal(NotReadReason.NoAnswerInTime, next.Of(Protection.SystemIntegrityProtection).NotReadBecause);
        Assert.Equal("Its last reading has still not come back, so it is not asked again on top of that one.", next.Of(Protection.SystemIntegrityProtection).Detail);

        // Once it has come back it is asked again, and what it answered late was never taken.
        hung.Answer = null;
        release.Set();
        var afterwards = next;
        for (var waited = 0; afterwards.Of(Protection.SystemIntegrityProtection).State != ReadingState.On && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
            afterwards = await record.RefreshAsync(CancellationToken.None);
        }

        Assert.Equal(ReadingState.On, afterwards.Of(Protection.SystemIntegrityProtection).State);
        Assert.Equal("A made-up answer.", afterwards.Of(Protection.SystemIntegrityProtection).Detail);
        Assert.Equal(2, hung.Asked);
    }

    [Fact]
    public void The_deadline_of_a_source_is_five_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(5), PostureRecord.GivenUpAfter);
    }

    // A source answers for exactly what it says it answers for. One that answers for less, for more, or for
    // something else has a defect, and none of what it said is taken.
    [Fact]
    public async Task A_source_that_answers_for_other_protections_than_its_own_is_not_read()
    {
        var at = _time.GetUtcNow();
        var less = new FakeSource("less", Protection.SystemIntegrityProtection, Protection.SealedSystemVolume)
        {
            Answer = _ => [Reading.Switched(Protection.SystemIntegrityProtection, on: true, "fake:less", at, "On.")],
        };
        var other = new FakeSource("other", Protection.Gatekeeper)
        {
            Answer = _ => [Reading.Switched(Protection.RemoteLogin, on: false, "fake:other", at, "Off.")],
        };
        var twice = new FakeSource("twice", Protection.GuestAccount)
        {
            Answer = _ => [Reading.Switched(Protection.GuestAccount, on: false, "fake:twice", at, "Off."), Reading.Switched(Protection.GuestAccount, on: true, "fake:twice", at, "On.")],
        };
        var nothing = new FakeSource("nothing", Protection.AutomaticLogin) { Answer = _ => null! };

        var posture = await Record(less, other, twice, nothing).RefreshAsync(CancellationToken.None);

        Assert.All(
            new[] { Protection.SystemIntegrityProtection, Protection.SealedSystemVolume, Protection.Gatekeeper, Protection.GuestAccount, Protection.AutomaticLogin },
            protection => Assert.Equal(NotReadReason.Failed, posture.Of(protection).NotReadBecause));
        Assert.Equal(NotReadReason.NoSource, posture.Of(Protection.RemoteLogin).NotReadBecause);
        Assert.Equal(4, _log.Entries.Count);
        Assert.All(_log.Entries, entry => Assert.Equal(LogLevel.Error, entry.Level));
    }

    [Fact]
    public void Two_sources_for_one_protection_are_refused_when_the_program_is_put_together()
    {
        var refused = Assert.Throws<InvalidOperationException>(() => Record(
            new FakeSource("one", Protection.Gatekeeper, Protection.RemoteLogin),
            new FakeSource("another", Protection.RemoteLogin)));

        Assert.Equal("More than one source answers for: RemoteLogin. A protection has one source.", refused.Message);
        Assert.Throws<InvalidOperationException>(() => Record(new FakeSource("unknown", (Protection)99)));
    }

    // One reading of posture is under way at a time. Whoever asks while one is, waits for that one, and no
    // source is asked twice at once.
    [Fact]
    public async Task Those_who_ask_while_posture_is_being_read_wait_for_that_one_reading()
    {
        using var release = new ManualResetEventSlim();
        var slow = new FakeSource("slow", Protection.Gatekeeper);
        slow.Answer = at =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return [FakeSource.Good(slow.Answers[0], at)];
        };
        var record = Record(slow);

        var asked = Enumerable.Range(0, 8).Select(_ => record.LatestAsync(CancellationToken.None)).ToList();
        await UntilAsync(() => slow.Asked == 1);
        release.Set();
        var answers = await Task.WhenAll(asked).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(1, slow.Asked);
        Assert.All(answers, answer => Assert.Same(answers[0], answer));
    }

    // Whoever asked may stop waiting. The reading goes on for the next who asks.
    [Fact]
    public async Task One_who_stops_waiting_does_not_stop_the_reading()
    {
        using var release = new ManualResetEventSlim();
        var slow = new FakeSource("slow", Protection.Gatekeeper);
        slow.Answer = at =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return [FakeSource.Good(slow.Answers[0], at)];
        };
        var record = Record(slow);
        using var impatient = new CancellationTokenSource();

        var first = record.LatestAsync(impatient.Token);
        await UntilAsync(() => slow.Asked == 1);
        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);

        var second = record.LatestAsync(CancellationToken.None);
        release.Set();

        Assert.Equal(ReadingState.On, (await second.WaitAsync(TimeSpan.FromSeconds(30))).Of(Protection.Gatekeeper).State);
        Assert.Equal(1, slow.Asked);
    }

    private sealed class BrokenSystem : IRunningSystem
    {
        public CSharpFunctionalExtensions.Maybe<MacOSVersion> Version() => throw new InvalidOperationException("A defect in the port.");
    }
}
