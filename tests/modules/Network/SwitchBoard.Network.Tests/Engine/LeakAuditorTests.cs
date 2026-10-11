using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Domain.Engine;
using static SwitchBoard.Network.Tests.Engine.Running;

namespace SwitchBoard.Network.Tests.Engine;

/// <summary>
/// How often the engine is read for the leak audit, however often the audit is asked for: one audit under way
/// at a time, shared by whoever asks meanwhile, and handed again for three seconds and no longer.
/// </summary>
public sealed class LeakAuditorTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));

    /// <summary>What makes an audit for a test: it counts how often it is asked, and can be held back, fail, or throw.</summary>
    private sealed class Maker
    {
        private int _made;

        public int Made => Volatile.Read(ref _made);

        /// <summary>When set, an audit is not finished until this is.</summary>
        public TaskCompletionSource? HeldBack { get; set; }

        public Result<LeakAudit, Error>? Answer { get; set; }

        public Exception? Defect { get; set; }

        /// <summary>The token each audit was made with, to see that none is the token of whoever asked.</summary>
        public List<CancellationToken> Tokens { get; } = [];

        public async Task<Result<LeakAudit, Error>> MakeAsync(CancellationToken cancellation)
        {
            Interlocked.Increment(ref _made);
            lock (Tokens)
            {
                Tokens.Add(cancellation);
            }

            if (HeldBack is { } held)
            {
                await held.Task;
            }

            if (Defect is not null)
            {
                throw Defect;
            }

            // A new audit each time, so that one that is handed again is told from one that was made again.
            return Answer ?? LeakRules.Audit(Good, MachineIpv6.NoGlobalAddress);
        }
    }

    private LeakAuditor Auditor(Maker maker) => new(maker.MakeAsync, _time);

    private static async Task UntilAsync(Func<bool> holds)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (!holds())
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2), patience.Token);
        }
    }

    // The value is named, and this is where it is held: an audit is handed again for three seconds.
    [Fact]
    public void A_finished_audit_is_handed_again_for_three_seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(3), LeakAuditor.HandedAgainFor);
    }

    // SECURITY INVARIANT: one audit is under way at a time. Whoever asks while one is, waits for that one and
    // shares it, so that as many callers as the listener takes cost the engine one reading and not as many.
    [Fact]
    public async Task While_an_audit_is_under_way_whoever_asks_waits_for_it_and_shares_it()
    {
        var maker = new Maker { HeldBack = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var auditor = Auditor(maker);

        Task<Result<LeakAudit, Error>>[] asked = [.. Enumerable.Range(0, 64).Select(_ => auditor.AuditAsync(CancellationToken.None))];
        await UntilAsync(() => maker.Made > 0);
        await Task.Delay(TimeSpan.FromMilliseconds(50));

        Assert.Equal(1, maker.Made);
        Assert.All(asked, waiting => Assert.False(waiting.IsCompleted));

        maker.HeldBack.SetResult();
        var audits = await Task.WhenAll(asked);

        Assert.Equal(1, maker.Made);
        Assert.All(audits, audit => Assert.Same(audits[0].Value, audit.Value));
    }

    // SECURITY INVARIANT: an audit that was just made is handed again to whoever asks within three seconds, and
    // never longer: after that the engine is read again.
    [Fact]
    public async Task A_finished_audit_is_handed_again_within_three_seconds_and_never_longer()
    {
        var maker = new Maker();
        var auditor = Auditor(maker);

        var first = (await auditor.AuditAsync(CancellationToken.None)).Value;
        var atOnce = (await auditor.AuditAsync(CancellationToken.None)).Value;
        _time.Advance(LeakAuditor.HandedAgainFor - TimeSpan.FromMilliseconds(1));
        var justWithin = (await auditor.AuditAsync(CancellationToken.None)).Value;

        Assert.Equal(1, maker.Made);
        Assert.Same(first, atOnce);
        Assert.Same(first, justWithin);

        _time.Advance(TimeSpan.FromMilliseconds(1));
        var after = (await auditor.AuditAsync(CancellationToken.None)).Value;

        Assert.Equal(2, maker.Made);
        Assert.NotSame(first, after);

        // The three seconds are counted from the audit that was made, not from when it was last handed out.
        _time.Advance(LeakAuditor.HandedAgainFor - TimeSpan.FromMilliseconds(1));
        Assert.Same(after, (await auditor.AuditAsync(CancellationToken.None)).Value);
        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.NotSame(after, (await auditor.AuditAsync(CancellationToken.None)).Value);
        Assert.Equal(3, maker.Made);
    }

    // The three seconds begin when an audit is finished. One that took long to make is not stale as it arrives.
    [Fact]
    public async Task The_time_an_audit_is_handed_again_for_begins_when_it_is_finished()
    {
        var maker = new Maker { HeldBack = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var auditor = Auditor(maker);

        var asked = auditor.AuditAsync(CancellationToken.None);
        await UntilAsync(() => maker.Made > 0);
        _time.Advance(TimeSpan.FromSeconds(5));
        maker.HeldBack.SetResult();
        var first = (await asked).Value;
        maker.HeldBack = null;

        _time.Advance(LeakAuditor.HandedAgainFor - TimeSpan.FromMilliseconds(1));

        Assert.Same(first, (await auditor.AuditAsync(CancellationToken.None)).Value);
        Assert.Equal(1, maker.Made);
    }

    // Nothing is kept beyond the three seconds: not for the next who asks, and not at all.
    [Fact]
    public async Task Nothing_is_kept_of_an_audit_beyond_the_time_it_is_handed_again_for()
    {
        var maker = new Maker();
        var auditor = Auditor(maker);

        await auditor.AuditAsync(CancellationToken.None);
        Assert.True(auditor.KeepsAnAudit);
        _time.Advance(LeakAuditor.HandedAgainFor - TimeSpan.FromMilliseconds(1));
        Assert.True(auditor.KeepsAnAudit);

        _time.Advance(TimeSpan.FromMilliseconds(1));

        Assert.False(auditor.KeepsAnAudit);
        Assert.Equal(1, maker.Made);
    }

    // The audit is made when someone asks for it, and at no other time.
    [Fact]
    public async Task Nothing_asks_on_a_timer()
    {
        var maker = new Maker();
        var auditor = Auditor(maker);

        _time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(0, maker.Made);

        await auditor.AuditAsync(CancellationToken.None);
        for (var minute = 0; minute < 120; minute++)
        {
            _time.Advance(TimeSpan.FromSeconds(30));
        }

        Assert.Equal(1, maker.Made);
        Assert.False(auditor.KeepsAnAudit);
    }

    // An engine that does not answer is not asked again by everyone who asks in the same three seconds either.
    [Fact]
    public async Task An_engine_that_did_not_answer_is_said_again_for_as_long_and_then_asked_again()
    {
        var unavailable = new EngineUnavailableError("The engine's controller could not be reached.");
        var maker = new Maker { Answer = unavailable };
        var auditor = Auditor(maker);

        Assert.Equal(unavailable, (await auditor.AuditAsync(CancellationToken.None)).Error);
        Assert.Equal(unavailable, (await auditor.AuditAsync(CancellationToken.None)).Error);
        Assert.Equal(1, maker.Made);

        maker.Answer = null;
        _time.Advance(LeakAuditor.HandedAgainFor);

        Assert.True((await auditor.AuditAsync(CancellationToken.None)).IsSuccess);
        Assert.Equal(2, maker.Made);
    }

    // Whoever asked may stop waiting. The audit goes on to its end, for the others and for the next who asks.
    [Fact]
    public async Task A_caller_that_gives_up_is_cancelled_and_takes_the_audit_from_nobody_else()
    {
        var maker = new Maker { HeldBack = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var auditor = Auditor(maker);
        using var cancellation = new CancellationTokenSource();

        var givesUp = auditor.AuditAsync(cancellation.Token);
        await UntilAsync(() => maker.Made > 0);
        var waits = auditor.AuditAsync(CancellationToken.None);
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => givesUp);
        Assert.False(waits.IsCompleted);

        maker.HeldBack.SetResult();

        Assert.True((await waits).IsSuccess);
        Assert.Equal(1, maker.Made);
        Assert.All(maker.Tokens, token => Assert.False(token.CanBeCanceled));

        using var gone = new CancellationTokenSource();
        await gone.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => auditor.AuditAsync(gone.Token));
    }

    // A defect in what makes the audit reaches whoever was waiting, and is not kept for the next who asks.
    [Fact]
    public async Task An_audit_that_threw_is_not_handed_again()
    {
        var maker = new Maker { Defect = new InvalidOperationException("made up") };
        var auditor = Auditor(maker);

        await Assert.ThrowsAsync<InvalidOperationException>(() => auditor.AuditAsync(CancellationToken.None));
        Assert.False(auditor.KeepsAnAudit);

        maker.Defect = null;

        Assert.True((await auditor.AuditAsync(CancellationToken.None)).IsSuccess);
        Assert.Equal(2, maker.Made);
    }
}
