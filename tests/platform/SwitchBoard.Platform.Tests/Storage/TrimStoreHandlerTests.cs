using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Tests.Fakes;

namespace SwitchBoard.Platform.Tests.Storage;

public sealed class TrimStoreHandlerTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Millisecond = TimeSpan.FromMilliseconds(1);

    // The shortest window and the smallest cap, so that a trail beyond either is quick to make.
    private static readonly AuditRetention AuditKept = AuditRetention.Create(ControlAuditConsts.LowestRetentionDays, ControlAuditConsts.LowestCap).Value;
    private static readonly DeadTokenRetention DeadTokensKept = DeadTokenRetention.Default;
    private static readonly StoreUnavailableError Held = new("The store is held by something else.");

    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryControlAuditRepository _audit = new();
    private readonly InMemoryAccessTokenRepository _tokens = new();
    private readonly FakeStoreJournal _journal = new();
    private readonly RecordingLogger<TrimStore> _log = new();

    private Task<Result<StoreTrimSummary, Error>> TrimAsync(CancellationToken cancellation = default) =>
        TrimStoreHandler.Handle(new TrimStore(), AuditKept, DeadTokensKept, _audit, _tokens, _journal, _time, _log, cancellation);

    private async Task<ControlAuditEntry> RecordAsync(DateTimeOffset occurredAt, AccessTokenId? by = null, string value = "seattle")
    {
        var actor = by is { } tokenId ? Actor.ForAccessToken(tokenId, "dashboard").Value : Actor.ForLocalOperator("operator").Value;
        var entry = ControlAuditEntry.Record(
            ControlAuditEntryId.New(occurredAt), occurredAt, actor, new ControlAction(ControlActionKind.SelectProxy, "Exit", value), ControlOutcome.Succeeded, null);
        await _audit.AppendAsync(entry, CancellationToken.None);
        return entry;
    }

    private async Task<AccessToken> IssueAsync(DateTimeOffset issuedAt, TimeSpan? lifetime = null, DateTimeOffset? revokedAt = null)
    {
        var token = AccessToken.Issue(
            AccessTokenId.New(issuedAt), AccessTokenName.Create("dashboard").Value, AccessPermissions.Observe, AccessTokenSecret.Generate().ComputeDigest(), issuedAt, lifetime).Value;
        if (revokedAt is { } at)
        {
            token.Revoke(at);
        }

        await _tokens.AddAsync(token, CancellationToken.None);
        return token;
    }

    // An ordinary day: everything is within its limits. It costs the two readings and nothing else: no row is
    // written, the journal is left alone, and the log is not written to.
    [Fact]
    public async Task With_everything_within_its_limits_nothing_is_removed_written_or_said()
    {
        await RecordAsync(Now.AddDays(-29));
        await RecordAsync(Now.AddHours(-1));
        var valid = await IssueAsync(Now.AddDays(-400));
        var lately = await IssueAsync(Now.AddDays(-200), revokedAt: Now.AddDays(-89));

        var trimmed = await TrimAsync();

        Assert.Same(StoreTrimSummary.Nothing, trimmed.Value);
        Assert.Equal((0, 0, false), (trimmed.Value.AuditEntriesDropped, trimmed.Value.AccessTokensRemoved, trimmed.Value.JournalCutBack));
        Assert.Equal(2, _audit.Entries.Count);
        Assert.Equal(0, _audit.Dropped);
        Assert.Equal([valid.Id, lately.Id], _tokens.Tokens.Select(token => token.Id).Order());
        Assert.Empty(_journal.Checkpoints);
        Assert.Empty(_log.Lines);
    }

    [Fact]
    public async Task An_empty_store_is_trimmed_to_nothing_and_nothing_is_said()
    {
        var trimmed = await TrimAsync();

        Assert.Same(StoreTrimSummary.Nothing, trimmed.Value);
        Assert.Empty(_journal.Checkpoints);
        Assert.Empty(_log.Lines);
    }

    // Exactly at the limit an entry stays; a millisecond past it, it goes.
    [Fact]
    public async Task Entries_outside_the_window_go_and_the_one_exactly_at_its_beginning_stays()
    {
        var windowStart = Now - AuditKept.Period;
        await RecordAsync(windowStart.AddDays(-300), value: "long ago");
        await RecordAsync(windowStart - Millisecond, value: "a millisecond too old");
        var atTheLimit = await RecordAsync(windowStart, value: "exactly at the limit");
        var young = await RecordAsync(Now, value: "now");

        var trimmed = await TrimAsync();

        Assert.Equal(2, trimmed.Value.AuditEntriesDropped);
        Assert.Equal([atTheLimit, young], _audit.Entries);
        Assert.Equal(new AuditTrailExtent(Recorded: 4, Dropped: 2, OldestKeptAt: windowStart), await _audit.GetExtentAsync(CancellationToken.None));
    }

    // "In doubt, an entry is kept": an entry inside the window is never dropped for its age, and neither is one
    // recorded after it. A clock that was wrong for one entry does not take the entries around it.
    [Fact]
    public async Task An_entry_inside_the_window_shields_what_was_recorded_after_it()
    {
        await RecordAsync(Now.AddDays(-400), value: "old");
        var inside = await RecordAsync(Now.AddDays(-1), value: "inside");
        var stamped1970 = await RecordAsync(DateTimeOffset.UnixEpoch, value: "recorded while the clock was wrong");
        var last = await RecordAsync(Now, value: "now");

        var trimmed = await TrimAsync();

        Assert.Equal(1, trimmed.Value.AuditEntriesDropped);
        Assert.Equal([inside, stamped1970, last], _audit.Entries);
    }

    [Fact]
    public async Task Entries_beyond_the_cap_go_oldest_first_and_exactly_the_cap_stays()
    {
        for (var index = 1; index <= AuditKept.Cap; index++)
        {
            await RecordAsync(Now.AddMinutes(-AuditKept.Cap + index), value: $"entry-{index}");
        }

        Assert.Same(StoreTrimSummary.Nothing, (await TrimAsync()).Value);

        await RecordAsync(Now, value: "one more");
        await RecordAsync(Now, value: "and another");
        var trimmed = await TrimAsync();

        Assert.Equal(2, trimmed.Value.AuditEntriesDropped);
        Assert.Equal(AuditKept.Cap, _audit.Entries.Count);
        Assert.Equal("entry-3", _audit.Entries[0].RequestedValue);
        Assert.Equal("and another", _audit.Entries[^1].RequestedValue);
        Assert.Equal(2, _audit.Dropped);
    }

    [Fact]
    public async Task Whichever_limit_is_reached_first_decides()
    {
        // Seven are outside the window, and the trail is three beyond its cap: the window takes more.
        for (var index = 1; index <= 7; index++)
        {
            await RecordAsync(Now.AddDays(-60), value: $"old-{index}");
        }

        for (var index = 1; index <= AuditKept.Cap - 4; index++)
        {
            await RecordAsync(Now, value: $"young-{index}");
        }

        Assert.Equal(7, (await TrimAsync()).Value.AuditEntriesDropped);
        Assert.Equal("young-1", _audit.Entries[0].RequestedValue);

        // Now none is outside the window, and five more make it one beyond its cap: the cap takes it.
        for (var index = 1; index <= 5; index++)
        {
            await RecordAsync(Now, value: $"later-{index}");
        }

        Assert.Equal(1, (await TrimAsync()).Value.AuditEntriesDropped);
        Assert.Equal("young-2", _audit.Entries[0].RequestedValue);
        Assert.Equal(8, _audit.Dropped);
    }

    // SECURITY INVARIANT: a token that is still valid is never removed. And what the audit trail says of a
    // token that was removed stays: an entry holds the token's id and its name, not the token.
    [Fact]
    public async Task Dead_tokens_go_after_their_period_and_no_other_token_is_touched()
    {
        var neverExpires = await IssueAsync(Now.AddYears(-5));
        var stillValid = await IssueAsync(Now.AddDays(-80), lifetime: TimeSpan.FromDays(90));
        var expiredLately = await IssueAsync(Now.AddDays(-100), lifetime: TimeSpan.FromDays(90));
        var expiredLongAgo = await IssueAsync(Now.AddDays(-200), lifetime: TimeSpan.FromDays(90));
        var revokedLately = await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-90));
        var revokedLongAgo = await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-90) - Millisecond);
        var named = await RecordAsync(Now.AddDays(-1), by: revokedLongAgo.Id);

        var trimmed = await TrimAsync();

        Assert.Equal(2, trimmed.Value.AccessTokensRemoved);
        Assert.Equal(
            new[] { neverExpires.Id, stillValid.Id, expiredLately.Id, revokedLately.Id }.Order(),
            _tokens.Tokens.Select(token => token.Id).Order());
        Assert.DoesNotContain(_tokens.Tokens, token => token.Id == expiredLongAgo.Id);

        var entry = Assert.Single(_audit.Entries);
        Assert.Same(named, entry);
        Assert.Equal((revokedLongAgo.Id, "dashboard"), (entry.ActorTokenId, entry.ActorName));
    }

    [Fact]
    public async Task What_a_trim_removed_is_said_in_one_line_and_the_journal_is_cut_back_once()
    {
        await RecordAsync(Now.AddDays(-31));
        await RecordAsync(Now.AddDays(-31));
        await RecordAsync(Now);
        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));

        var trimmed = await TrimAsync();

        Assert.Equal(new StoreTrimSummary(AuditEntriesDropped: 2, AccessTokensRemoved: 1, JournalCutBack: true), trimmed.Value);
        Assert.Single(_journal.Checkpoints);

        var (level, line, exception) = Assert.Single(_log.Lines);
        Assert.Equal(LogLevel.Information, level);
        Assert.Null(exception);
        Assert.Equal(
            "The store was trimmed. 2 audit entries were dropped, being older than 30 days or beyond the newest 1000; "
            + "1 access tokens were removed, having been dead for more than 90 days. The store's journal was cut back.",
            line);

        // And the next trim, which finds nothing, says nothing and leaves the journal alone.
        Assert.Same(StoreTrimSummary.Nothing, (await TrimAsync()).Value);
        Assert.Single(_journal.Checkpoints);
        Assert.Single(_log.Lines);
    }

    [Fact]
    public async Task Removing_only_tokens_or_only_entries_is_said_and_the_journal_is_cut_back_for_either()
    {
        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));
        Assert.Equal(new StoreTrimSummary(0, 1, true), (await TrimAsync()).Value);

        await RecordAsync(Now.AddDays(-31));
        Assert.Equal(new StoreTrimSummary(1, 0, true), (await TrimAsync()).Value);

        Assert.Equal(2, _journal.Checkpoints.Count);
        Assert.Equal(2, _log.Lines.Count);
    }

    // A trim is maintenance, not a control action. Were it audited, the trail would grow by an entry a day for
    // being trimmed, and the entry would say that nobody did it.
    [Fact]
    public async Task A_trim_is_not_a_control_command_and_leaves_no_audit_entry()
    {
        var kept = await RecordAsync(Now);
        await RecordAsync(Now.AddDays(-31));
        _audit.Entries.Reverse();

        await TrimAsync();
        await TrimAsync();

        Assert.False(typeof(IControlCommand).IsAssignableFrom(typeof(TrimStore)));
        Assert.DoesNotContain(typeof(TrimStore).GetInterfaces(), contract => contract.IsGenericType && contract.GetGenericTypeDefinition() == typeof(IRequest<>));
        Assert.Equal([kept], _audit.Entries);
        Assert.Equal(2, (await _audit.GetExtentAsync(CancellationToken.None)).Recorded);
    }

    // A caller that goes away before anything was decided has trimmed nothing.
    [Fact]
    public async Task A_caller_that_has_gone_away_before_anything_was_decided_trims_nothing()
    {
        await RecordAsync(Now.AddDays(-31));
        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));
        using var caller = new CancellationTokenSource();
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => TrimAsync(caller.Token));

        Assert.Single(_audit.Entries);
        Assert.Single(_tokens.Tokens);
        Assert.Empty(_journal.Checkpoints);
        Assert.Empty(_log.Lines);
    }

    // Once something has gone, the rest is finished whatever the caller does: the tokens are looked at, the
    // journal is cut back, and what was removed is said. Until then the caller is still listened to.
    [Fact]
    public async Task Once_something_has_been_dropped_the_trim_is_finished_whatever_the_caller_does()
    {
        using var caller = new CancellationTokenSource();

        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));
        await TrimAsync(caller.Token);
        Assert.Equal(caller.Token, Assert.Single(_tokens.RemovalTokens));

        await RecordAsync(Now.AddDays(-31));
        await TrimAsync(caller.Token);

        Assert.Equal(CancellationToken.None, _tokens.RemovalTokens[^1]);
        Assert.All(_journal.Checkpoints, token => Assert.Equal(CancellationToken.None, token));
        Assert.Equal(2, _journal.Checkpoints.Count);
    }

    // A store that refuses is a failure that is handed back, not thrown: whoever asked says it once.
    [Fact]
    public async Task A_store_that_refuses_the_trail_is_a_failure_and_is_not_asked_about_the_tokens()
    {
        await RecordAsync(Now.AddDays(-31));
        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));
        _audit.Refusal = Held;

        var trimmed = await TrimAsync();

        Assert.Same(Held, trimmed.Error);
        Assert.Empty(_tokens.RemovalTokens);
        Assert.Single(_tokens.Tokens);
        Assert.Empty(_journal.Checkpoints);
        Assert.Empty(_log.Lines);

        // The next day's trim, with the store free again, does what this one could not.
        _audit.Refusal = null;
        Assert.Equal(new StoreTrimSummary(1, 1, true), (await TrimAsync()).Value);
    }

    [Fact]
    public async Task What_was_dropped_before_the_store_refused_is_still_said_and_the_trim_is_a_failure()
    {
        await RecordAsync(Now.AddDays(-31));
        await IssueAsync(Now.AddDays(-300), revokedAt: Now.AddDays(-91));
        _tokens.Refusal = Held;

        var trimmed = await TrimAsync();

        Assert.Same(Held, trimmed.Error);
        Assert.Empty(_audit.Entries);
        Assert.Single(_tokens.Tokens);
        Assert.Single(_journal.Checkpoints);
        Assert.Contains("1 audit entries were dropped", Assert.Single(_log.Lines).Text, StringComparison.Ordinal);
        Assert.Contains("0 access tokens were removed", Assert.Single(_log.Lines).Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_store_that_refuses_the_tokens_with_nothing_dropped_is_a_failure_and_nothing_is_said()
    {
        _tokens.Refusal = Held;

        var trimmed = await TrimAsync();

        Assert.Same(Held, trimmed.Error);
        Assert.Empty(_journal.Checkpoints);
        Assert.Empty(_log.Lines);
    }

    // The journal is housekeeping. Left as it is because the store was in use, it does not undo the trim or
    // make it a failure: the line says so, and the next trim that removes something asks again.
    [Fact]
    public async Task A_journal_that_could_not_be_cut_back_is_said_and_the_trim_still_succeeded()
    {
        await RecordAsync(Now.AddDays(-31));
        _journal.Refusal = new StoreUnavailableError("The store's journal was not cut back: the store was being read or written at that moment.");

        var trimmed = await TrimAsync();

        Assert.Equal(new StoreTrimSummary(1, 0, JournalCutBack: false), trimmed.Value);
        Assert.EndsWith(
            "The store's journal was not cut back: the store was being read or written at that moment.",
            Assert.Single(_log.Lines).Text,
            StringComparison.Ordinal);
    }
}
