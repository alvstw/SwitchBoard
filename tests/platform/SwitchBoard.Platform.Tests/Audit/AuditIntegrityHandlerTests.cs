using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Tests.Fakes;

namespace SwitchBoard.Platform.Tests.Audit;

/// <summary>
/// The two use cases of verifying the trail: the one the store's upkeep sends, which keeps what was found and
/// says a trail that does not verify, and the one a person asks for, which only answers. What a break is, is
/// the model's and is tested there; what the store hands the walk is tested on a real store.
/// </summary>
public sealed class AuditIntegrityHandlerTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly StoreUnavailableError Held = new("The audit trail was not verified: the store is held by something else, and did not come free in time (SQLite result code 5).");

    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryControlAuditRepository _audit = new();
    private readonly AuditIntegrityRecord _record = new();
    private readonly RecordingLogger<RefreshAuditIntegrity> _log = new();

    private static AuditTrailIntegrity Intact(long entries) => new(entries, null);

    private static AuditTrailIntegrity Broken(long checkedBefore, long sequence, AuditBreakKind kind) => new(checkedBefore, new AuditBreak(sequence, kind));

    /// <summary>The upkeep's step, a day after the one before.</summary>
    private async Task<AuditIntegrityDto> RefreshAsync(AuditTrailIntegrity found)
    {
        _audit.Found = found;
        _time.Advance(TimeSpan.FromDays(1));
        return (await RefreshAuditIntegrityHandler.Handle(new RefreshAuditIntegrity(), _audit, _record, _time, _log, CancellationToken.None)).Value;
    }

    private Task<Result<ControlAuditTrailDto, Error>> TrailAsync() =>
        GetRecentControlAuditHandler.Handle(new GetRecentControlAudit(50), _audit, _record, CancellationToken.None);

    // ---- the upkeep's verification --------------------------------------------------------------------------------

    [Fact]
    public async Task What_a_verification_found_is_kept_with_the_instant_it_was_reached()
    {
        Assert.Null(_record.Last);

        var answered = await RefreshAsync(Intact(1_234));

        Assert.Equal(new AuditIntegrityDto(Intact: true, Now.AddDays(1), EntriesChecked: 1_234, FirstBreak: null), answered);
        Assert.Equal(new AuditVerification(Intact(1_234), Now.AddDays(1)), _record.Last);
        Assert.Equal(1, _audit.Walks);

        // The next one replaces it whole.
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Altered));
        Assert.Equal(new AuditVerification(Broken(56, 57, AuditBreakKind.Altered), Now.AddDays(2)), _record.Last);
    }

    // A trail that verifies is what is expected every day: nothing is said about it, not at the first
    // verification and not at any after.
    [Fact]
    public async Task A_trail_that_verifies_is_not_said()
    {
        await RefreshAsync(Intact(0));
        await RefreshAsync(Intact(10));
        await RefreshAsync(Intact(4));

        Assert.Empty(_log.Lines);
    }

    // SECURITY INVARIANT: a trail that does not verify is said once, as an error, with the place and the kind,
    // and again only when what is found changes. It is asked every day, and a line a day would bury the first.
    [Fact]
    public async Task A_trail_that_does_not_verify_is_said_once_as_an_error_with_the_place_and_the_kind()
    {
        await RefreshAsync(Intact(60));
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Altered));

        var (level, line, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Error, level);
        Assert.Null(exception);
        Assert.Equal(
            "The audit trail does not verify. The first break is at entry 57, and is of the kind Altered: what the entry says does not match the link it carries. "
            + "The 56 entries before it follow from each other; what the trail holds from that entry on is not vouched for. Entries go on being recorded.",
            line);

        // The same finding the next day, and the day after, with more recorded since: nothing more is said.
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Altered));
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Altered));

        // Nor when the oldest entries were dropped meanwhile: fewer stand before the break, and it is the same break.
        await RefreshAsync(Broken(12, 57, AuditBreakKind.Altered));

        Assert.Single(_log.Lines);
        Assert.Equal(Broken(12, 57, AuditBreakKind.Altered), _record.Last!.Integrity);
        Assert.Equal(Now.AddDays(5), _record.Last.At);
    }

    [Fact]
    public async Task It_is_said_at_the_first_verification_too_when_the_trail_does_not_verify_then()
    {
        await RefreshAsync(Broken(0, 1, AuditBreakKind.ReorderedOrReplaced));

        var (level, line, _) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Error, level);
        Assert.Contains("The first break is at entry 1, and is of the kind ReorderedOrReplaced: the entry carries no link, or one that does not follow", line, StringComparison.Ordinal);
        Assert.Contains("The 0 entries before it", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task It_is_said_again_when_the_place_or_the_kind_changes()
    {
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Altered));
        await RefreshAsync(Broken(56, 57, AuditBreakKind.ReorderedOrReplaced));
        await RefreshAsync(Broken(40, 41, AuditBreakKind.Removed));
        await RefreshAsync(Broken(40, 41, AuditBreakKind.Removed));

        Assert.Equal(3, _log.Lines.Count);
        Assert.All(_log.Lines, line => Assert.Equal(LogLevel.Error, line.Level));
        Assert.Contains("entry 57, and is of the kind ReorderedOrReplaced", _log.Lines[1].Text, StringComparison.Ordinal);
        Assert.Contains("entry 41, and is of the kind Removed: the number is missing from the trail", _log.Lines[2].Text, StringComparison.Ordinal);
    }

    // A trail that verifies again has not been set right by anything of SwitchBoard's: either the break left
    // with the oldest entries, or someone made the links again. That is a change of what is found, and is said.
    [Fact]
    public async Task A_trail_that_verifies_again_is_said_once_with_what_was_found_before()
    {
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Removed));
        await RefreshAsync(Intact(20));
        await RefreshAsync(Intact(21));

        Assert.Equal(2, _log.Lines.Count);
        var (level, line, _) = _log.Lines[1];
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal(
            "The audit trail verifies again: the 20 entries it holds follow from each other. At the verification before, the first break was at entry 57, of the kind Removed. "
            + "Either that entry has since been dropped with the oldest, or the links were made again.",
            line);

        // And broken once more, it is an error once more.
        await RefreshAsync(Broken(56, 57, AuditBreakKind.Removed));
        Assert.Equal(LogLevel.Error, _log.Lines[2].Level);
    }

    // A store that refuses the walk is a failure handed back, not thrown: whoever asked says it once. What was
    // found before stays what the trail answers with, as old as it is.
    [Fact]
    public async Task A_store_that_refuses_the_walk_is_a_failure_and_what_was_found_before_stays()
    {
        await RefreshAsync(Intact(7));
        _audit.WalkRefusal = Held;
        _time.Advance(TimeSpan.FromDays(1));

        var refused = await RefreshAuditIntegrityHandler.Handle(new RefreshAuditIntegrity(), _audit, _record, _time, _log, CancellationToken.None);

        Assert.Same(Held, refused.Error);
        Assert.Equal(new AuditVerification(Intact(7), Now.AddDays(1)), _record.Last);
        Assert.Empty(_log.Lines);
    }

    [Fact]
    public async Task A_caller_that_has_gone_away_has_verified_nothing()
    {
        using var caller = new CancellationTokenSource();
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => RefreshAuditIntegrityHandler.Handle(new RefreshAuditIntegrity(), _audit, _record, _time, _log, caller.Token));

        Assert.Null(_record.Last);
        Assert.Empty(_log.Lines);
    }

    // It is upkeep, like the trim it follows: no program sends it, and it leaves no audit entry. Were it
    // audited, the trail would grow by an entry a day for being looked at.
    [Fact]
    public async Task Verifying_is_not_a_control_command_and_leaves_no_audit_entry()
    {
        await RefreshAsync(Intact(0));
        await VerifyAuditTrailHandler.Handle(new VerifyAuditTrail(), _audit, _time, CancellationToken.None);

        Assert.Empty(_audit.Entries);
        Assert.False(typeof(IControlCommand).IsAssignableFrom(typeof(RefreshAuditIntegrity)));
        Assert.DoesNotContain(typeof(RefreshAuditIntegrity).GetInterfaces(), contract => contract.IsGenericType && contract.GetGenericTypeDefinition() == typeof(IRequest<>));
        Assert.False(typeof(IControlCommand).IsAssignableFrom(typeof(VerifyAuditTrail)));
        Assert.True(typeof(IQuery<AuditIntegrityDto>).IsAssignableFrom(typeof(VerifyAuditTrail)));
    }

    // ---- verifying now, for whoever asks ---------------------------------------------------------------------------

    [Fact]
    public async Task Verifying_now_answers_what_the_walk_found_as_of_now()
    {
        _audit.Found = Intact(3);
        var intact = await VerifyAuditTrailHandler.Handle(new VerifyAuditTrail(), _audit, _time, CancellationToken.None);

        _audit.Found = Broken(2, 3, AuditBreakKind.Removed);
        _time.Advance(TimeSpan.FromMinutes(5));
        var broken = await VerifyAuditTrailHandler.Handle(new VerifyAuditTrail(), _audit, _time, CancellationToken.None);

        Assert.Equal(new AuditIntegrityDto(Intact: true, Now, EntriesChecked: 3, FirstBreak: null), intact.Value);
        Assert.Equal(new AuditIntegrityDto(Intact: false, Now.AddMinutes(5), EntriesChecked: 2, new AuditBreakDto(3, AuditBreakKind.Removed)), broken.Value);
        Assert.Equal(2, _audit.Walks);
    }

    // It is a query: it changes nothing an observer could notice. What a daemon answers with the trail is its
    // own upkeep's to write, so a person who verifies does not move that answer.
    [Fact]
    public async Task Verifying_now_keeps_nothing_and_says_nothing()
    {
        await RefreshAsync(Intact(7));
        var kept = _record.Last;
        _audit.Found = Broken(2, 3, AuditBreakKind.Altered);

        await VerifyAuditTrailHandler.Handle(new VerifyAuditTrail(), _audit, _time, CancellationToken.None);

        Assert.Same(kept, _record.Last);
        Assert.Empty(_log.Lines);
    }

    [Fact]
    public async Task Verifying_now_hands_a_store_that_refuses_back_as_a_failure()
    {
        _audit.WalkRefusal = Held;

        var refused = await VerifyAuditTrailHandler.Handle(new VerifyAuditTrail(), _audit, _time, CancellationToken.None);

        Assert.Same(Held, refused.Error);
    }

    // ---- what the trail answers with -------------------------------------------------------------------------------

    // The trail is asked for every few seconds, and a walk reads every entry it holds. So the answer is the
    // last verification's, as old as it says, and asking walks nothing.
    [Fact]
    public async Task The_trail_answers_with_the_last_verification_and_does_not_walk_for_it()
    {
        var before = (await TrailAsync()).Value;

        var verified = await RefreshAsync(Broken(4, 5, AuditBreakKind.Altered));
        _time.Advance(TimeSpan.FromHours(7));
        var first = (await TrailAsync()).Value;
        var second = (await TrailAsync()).Value;

        // Nothing where no verification was reached yet: that is neither intact nor not.
        Assert.Null(before.Integrity);
        Assert.Equal(new AuditIntegrityDto(Intact: false, Now.AddDays(1), EntriesChecked: 4, new AuditBreakDto(5, AuditBreakKind.Altered)), first.Integrity);
        Assert.Equal(verified, first.Integrity);
        Assert.Equal(first.Integrity, second.Integrity);
        Assert.Equal(1, _audit.Walks);
    }
}
