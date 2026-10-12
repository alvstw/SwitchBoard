using System.Collections.Concurrent;
using System.Diagnostics;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Cli;
using SwitchBoard.Composition;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;
using SQLitePCL;
using Wolverine;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The audit trail's window and cap, and the removal of dead access tokens, on a real SQLite file: what the
/// store itself does with the statements, which no fake can show. The rule is tested on the model, and the use
/// case on its handler; here it is the numbering the dropped count rests on, one statement for a set, what is
/// left on disk, and the whole of it through the started bus.
/// </summary>
public sealed class RetentionTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, 123, TimeSpan.Zero);
    private static readonly TimeSpan Millisecond = TimeSpan.FromMilliseconds(1);

    /// <summary>The shortest window and the smallest cap, so that a trail beyond either is quick to make.</summary>
    private static readonly AuditRetention Kept = AuditRetention.Create(ControlAuditConsts.LowestRetentionDays, ControlAuditConsts.LowestCap).Value;

    private static readonly DateTimeOffset WindowStart = Kept.WindowStartsAt(Now);

    /// <summary>The instant it is, to the millisecond: that is as finely as the store keeps one.</summary>
    private static DateTimeOffset RightNow() => DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    private const string Sequences = "SELECT group_concat(sequence, ',') FROM (SELECT sequence FROM control_audit_entries ORDER BY sequence)";

    /// <summary>The last number given, as the row that keeps it says it.</summary>
    private const string LastGiven = "SELECT sequence FROM control_audit_chain_end";

    // ---- made-up entries and tokens, in the shapes real ones have ------------------------------------------------

    /// <summary>An entry in one of the shapes the trail really holds: by a token or by the operator, done, refused, or failed.</summary>
    private static ControlAuditEntry Entry(DateTimeOffset occurredAt, int number = 0, ControlAuditEntryId? id = null)
    {
        var actor = (number % 3) switch
        {
            0 => Actor.ForAccessToken(new AccessTokenId(Guid.CreateVersion7(occurredAt)), $"dashboard-{number}").Value,
            1 => Actor.ForLocalOperator("operator").Value,
            _ => Actor.ForAccessToken(new AccessTokenId(Guid.CreateVersion7(occurredAt)), "status widget").Value,
        };
        var (kind, target, value, previous) = (number % 4) switch
        {
            0 => (ControlActionKind.SelectProxy, "Exit", (string?)$"proxy-{number}", (string?)$"proxy-{number - 1}"),
            1 => (ControlActionKind.IssueAccessToken, $"token-{number}", "Observe, Control", null),
            2 => (ControlActionKind.SetRecoveryMode, "recovery mode", "Watch", "Off"),
            _ => (ControlActionKind.RevokeAccessToken, $"0192{number:x8}", null, "Active"),
        };
        var (outcome, reason) = (number % 5) switch
        {
            3 => (ControlOutcome.Rejected, (string?)$"'proxy-{number}' is not a member of proxy group 'Exit'."),
            4 => (ControlOutcome.Failed, "The engine's controller could not be reached."),
            _ => (ControlOutcome.Succeeded, null),
        };

        return ControlAuditEntry.Record(
            id ?? ControlAuditEntryId.New(occurredAt), occurredAt, actor, new ControlAction(kind, target, value).WithPreviousValue(previous), outcome, reason);
    }

    private static AccessToken Token(DateTimeOffset issuedAt, TimeSpan? lifetime = null, DateTimeOffset? revokedAt = null, string name = "dashboard")
    {
        var token = AccessToken.Issue(
            AccessTokenId.New(issuedAt),
            AccessTokenName.Create(name).Value,
            AccessPermissions.Observe | AccessPermissions.Control,
            AccessTokenSecret.Generate().ComputeDigest(),
            issuedAt,
            lifetime).Value;
        if (revokedAt is { } at)
        {
            token.Revoke(at);
        }

        return token;
    }

    /// <summary>Every field of an entry, to say that what is returned is what was recorded.</summary>
    private static object Fields(ControlAuditEntry entry) => (
        entry.Id, entry.OccurredAt, entry.ActorKind, entry.ActorTokenId, entry.ActorName, entry.Action, entry.Target, entry.PreviousValue, entry.RequestedValue, entry.Outcome, entry.Reason);

    private static object Fields(AccessToken token) => (
        token.Id, token.Name, token.Permissions, Convert.ToHexString(token.SecretDigest.ToArray()), token.IssuedAt, token.ExpiresAt, token.RevokedAt, token.LastUsedAt);

    // ---- the store, asked as the handlers ask it, and by hand ----------------------------------------------------

    private static Task AppendAsync(TemporaryStore store, params ControlAuditEntry[] entries) => store.InScopeAsync<IServiceProvider>(async services =>
    {
        // As a program records them: through the trail, in the order given, each given its number and linked
        // to the one before. One step for all of them, so that thousands are written as quickly as one, and
        // none of them kept in memory once it is written.
        var database = services.GetRequiredService<SwitchBoardDbContext>();
        var trail = services.GetRequiredService<IControlAuditRepository>();
        await using var step = await database.Database.BeginTransactionAsync();
        foreach (var entry in entries)
        {
            await trail.AppendAsync(entry, CancellationToken.None);
            database.ChangeTracker.Clear();
        }

        await step.CommitAsync();
    });

    private static Task AddAsync(TemporaryStore store, params AccessToken[] tokens) => store.InScopeAsync<SwitchBoardDbContext>(async database =>
    {
        database.AccessTokens.AddRange(tokens);
        await database.SaveChangesAsync();
    });

    private static Task<AuditTrailExtent> ExtentAsync(TemporaryStore store) =>
        store.InScopeAsync<IControlAuditRepository, AuditTrailExtent>(repository => repository.GetExtentAsync(CancellationToken.None));

    private static Task<Result<long, Error>> TrimAsync(TemporaryStore store, AuditRetention retention, DateTimeOffset now) =>
        store.InScopeAsync<IControlAuditRepository, Result<long, Error>>(repository => repository.TrimAsync(retention, now, CancellationToken.None));

    private static Task<IReadOnlyList<ControlAuditEntry>> HeldAsync(TemporaryStore store) =>
        store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(repository => repository.GetRecentAsync(int.MaxValue, CancellationToken.None));

    private static Task<IReadOnlyList<AccessToken>> TokensAsync(TemporaryStore store) =>
        store.InScopeAsync<IAccessTokenRepository, IReadOnlyList<AccessToken>>(repository => repository.GetListAsync(CancellationToken.None));

    /// <summary>Has the store trimmed as the daemon's trimmer does: by the message, through the started bus.</summary>
    private static Task<Result<StoreTrimSummary, Error>> TrimThroughTheBusAsync(TemporaryStore store) =>
        store.InScopeAsync<IMessageBus, Result<StoreTrimSummary, Error>>(bus => bus.InvokeAsync<Result<StoreTrimSummary, Error>>(new TrimStore()));

    private static async Task<List<string>> ByHandAsync(TemporaryStore store, string sql, params (string Name, object Value)[] values)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in values)
        {
            command.Parameters.AddWithValue(name, value);
        }

        var rows = new List<string>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            rows.Add(string.Join('|', Enumerable.Range(0, reader.FieldCount).Select(column => reader.IsDBNull(column) ? "NULL" : reader.GetValue(column).ToString())));
        }

        return rows;
    }

    private static long JournalBytes(TemporaryStore store) => new FileInfo(store.DatabasePath + "-wal") is { Exists: true } journal ? journal.Length : 0;

    /// <summary>
    /// Does a piece of work on the store as one message does it, and answers with it every statement SQLite
    /// itself ran for it: the store's own account, whatever sent the statement and by which way. A value that
    /// was handed to a statement is written into it.
    /// </summary>
    private static Task<(TResult Result, IReadOnlyList<string> Statements)> WatchedAsync<TService, TResult>(TemporaryStore store, Func<TService, Task<TResult>> work)
        where TService : notnull => store.InScopeAsync<IServiceProvider, (TResult, IReadOnlyList<string>)>(async services =>
        {
            // The connection is held open for the whole of the work, so that it is one connection throughout.
            var database = services.GetRequiredService<SwitchBoardDbContext>().Database;
            await database.OpenConnectionAsync();
            var connection = ((SqliteConnection)database.GetDbConnection()).Handle!;
            var statements = new List<string>();
            raw.sqlite3_trace(connection, new strdelegate_trace((_, statement) => statements.Add(statement)), null);
            try
            {
                return (await work(services.GetRequiredService<TService>()), statements);
            }
            finally
            {
                // The connection goes back to be used again, and must not go on telling this test about it.
                raw.sqlite3_trace(connection, (strdelegate_trace?)null, null);
                await database.CloseConnectionAsync();
            }
        });

    private static IEnumerable<string> Deletes(IEnumerable<string> statements) =>
        statements.Where(statement => statement.TrimStart().StartsWith("DELETE", StringComparison.OrdinalIgnoreCase));

    // ---- the numbering that "dropped so far" rests on ------------------------------------------------------------

    // SECURITY INVARIANT: the trail never loses an entry without saying so. What it has dropped is read from
    // the numbering of its entries, and that is right only while three things hold: entries are numbered from
    // one, without a gap, and a number is never used twice. The store generates none of it. The step that
    // appends gives the number, one more than the last number given, which is kept in a row of its own. Each
    // of the three is seen here on the real store, an append that was refused and one that was taken back
    // included, and then with the trail trimmed empty, the file rebuilt, and every connection closed.
    [Fact]
    public async Task Entries_are_numbered_from_one_without_a_gap_and_a_number_is_never_used_twice()
    {
        await using var store = await TemporaryStore.CreateAsync();

        // The number is a column like any other, required, checked, and unique, and it is not the key: the key
        // is the entry's own id. Nothing in the store generates a number, and the store keeps no count of its
        // own that a number could be read from.
        var table = Assert.Single(await ByHandAsync(store, "SELECT sql FROM sqlite_master WHERE name = 'control_audit_entries'"));
        Assert.Contains("\"id\" TEXT NOT NULL CONSTRAINT \"PK_control_audit_entries\" PRIMARY KEY,", table, StringComparison.Ordinal);
        Assert.Contains("\"sequence\" INTEGER NOT NULL,", table, StringComparison.Ordinal);
        Assert.Contains("CONSTRAINT \"CK_control_audit_entries_sequence_is_a_number\" CHECK (typeof(sequence) = 'integer' AND sequence >= 1)", table, StringComparison.Ordinal);
        Assert.Equal(
            ["CREATE UNIQUE INDEX \"IX_control_audit_entries_sequence\" ON \"control_audit_entries\" (\"sequence\")"],
            await ByHandAsync(store, "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'control_audit_entries' AND sql IS NOT NULL"));
        Assert.Empty(await ByHandAsync(store, "SELECT name FROM sqlite_master WHERE name = 'sqlite_sequence' OR sql LIKE '%AUTOINCREMENT%'"));
        Assert.Empty(await ByHandAsync(store, LastGiven));

        await AppendAsync(store, [.. Enumerable.Range(1, 5).Select(number => Entry(Now, number))]);
        Assert.Equal(["1,2,3,4,5"], await ByHandAsync(store, Sequences));
        Assert.Equal(["5"], await ByHandAsync(store, LastGiven));

        // An append the store refuses, for an id that is already there, takes no number.
        var twice = ControlAuditEntryId.New(Now);
        await AppendAsync(store, Entry(Now, 6, twice));
        await Assert.ThrowsAsync<DbUpdateException>(() => AppendAsync(store, Entry(Now, 7, twice)));
        Assert.Equal(["6"], await ByHandAsync(store, LastGiven));
        await AppendAsync(store, Entry(Now, 7));
        Assert.Equal(["1,2,3,4,5,6,7"], await ByHandAsync(store, Sequences));

        // Nor does one that was taken back before it was finished: the number goes back with the entry.
        await store.InScopeAsync<IServiceProvider>(async services =>
        {
            await using var step = await services.GetRequiredService<SwitchBoardDbContext>().Database.BeginTransactionAsync();
            await services.GetRequiredService<IControlAuditRepository>().AppendAsync(Entry(Now, 8), CancellationToken.None);
            Assert.Equal([8L], await services.GetRequiredService<SwitchBoardDbContext>().Database.SqlQueryRaw<long>("SELECT sequence AS Value FROM control_audit_chain_end").ToListAsync());
            await step.RollbackAsync();
        });
        Assert.Equal(["7"], await ByHandAsync(store, LastGiven));
        await AppendAsync(store, Entry(Now, 8));
        Assert.Equal(["1,2,3,4,5,6,7,8"], await ByHandAsync(store, Sequences));
        Assert.Equal(["8"], await ByHandAsync(store, LastGiven));
        Assert.Equal(new AuditTrailExtent(Recorded: 8, Dropped: 0, OldestKeptAt: Now), await ExtentAsync(store));

        // A trim that leaves the trail empty does not make the numbering start again. With every entry gone,
        // and the file rebuilt, and every connection closed: the next number is the next.
        Assert.Equal(8, (await TrimAsync(store, Kept, Now.AddYears(1))).Value);
        await ByHandAsync(store, "VACUUM");
        StorePools.CloseFor(store.DatabasePath);
        Assert.Empty(await ByHandAsync(store, "SELECT 1 FROM control_audit_entries"));
        Assert.Equal(["8"], await ByHandAsync(store, LastGiven));
        Assert.Equal(new AuditTrailExtent(Recorded: 8, Dropped: 8, OldestKeptAt: null), await ExtentAsync(store));

        await AppendAsync(store, Entry(Now.AddYears(1), 9));
        Assert.Equal(["9"], await ByHandAsync(store, Sequences));
        Assert.Equal(["9"], await ByHandAsync(store, LastGiven));
        Assert.Equal(new AuditTrailExtent(Recorded: 9, Dropped: 8, OldestKeptAt: Now.AddYears(1)), await ExtentAsync(store));
    }

    [Fact]
    public async Task A_trail_that_was_never_written_to_has_dropped_nothing_and_a_trim_of_it_writes_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var extent = await ExtentAsync(store);
        var (trimmed, statements) = await WatchedAsync<IControlAuditRepository, Result<long, Error>>(
            store, repository => repository.TrimAsync(Kept, Now, CancellationToken.None));

        Assert.Equal(new AuditTrailExtent(Recorded: 0, Dropped: 0, OldestKeptAt: null), extent);
        Assert.Equal(0, trimmed.Value);

        // One reading, and that is all: nothing is asked to change.
        Assert.StartsWith("SELECT", Assert.Single(statements), StringComparison.Ordinal);
    }

    // ---- what a trim does to the trail ---------------------------------------------------------------------------

    [Fact]
    public async Task The_dropped_count_and_the_oldest_kept_are_the_same_after_a_restart_and_with_nothing_held()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var old = Enumerable.Range(1, 10).Select(number => Entry(WindowStart.AddDays(-number), number)).Reverse().ToArray();
        var young = Enumerable.Range(11, 5).Select(number => Entry(WindowStart.AddHours(number), number)).ToArray();
        await AppendAsync(store, [.. old, .. young]);

        Assert.Equal(10, (await TrimAsync(store, Kept, Now)).Value);
        var afterTheTrim = await ExtentAsync(store);
        Assert.Equal(new AuditTrailExtent(Recorded: 15, Dropped: 10, OldestKeptAt: young[0].OccurredAt), afterTheTrim);

        // A second composition over the same directory, with no connection left from the first: what a daemon
        // that was started again reads. Each one that is opened here is closed when the test ends, because
        // closing one removes the directory.
        StorePools.CloseFor(store.DatabasePath);
        await using var restarted = await TemporaryStore.OpenAsync(store.DataDirectory);
        Assert.Equal(afterTheTrim, await ExtentAsync(restarted));
        Assert.Equal(0, (await TrimAsync(restarted, Kept, Now)).Value);

        // A year on, everything it holds is outside the window, and all of it goes.
        Assert.Equal(5, (await TrimAsync(restarted, Kept, Now.AddYears(1))).Value);
        Assert.Equal(new AuditTrailExtent(Recorded: 15, Dropped: 15, OldestKeptAt: null), await ExtentAsync(restarted));
        Assert.Empty(await HeldAsync(restarted));

        // Started once more, with nothing held: what was dropped is still known, and the next entry counts on.
        StorePools.CloseFor(store.DatabasePath);
        await using var again = await TemporaryStore.OpenAsync(store.DataDirectory);
        Assert.Equal(new AuditTrailExtent(Recorded: 15, Dropped: 15, OldestKeptAt: null), await ExtentAsync(again));

        var next = Entry(Now.AddYears(1), 16);
        await AppendAsync(again, next);
        Assert.Equal(new AuditTrailExtent(Recorded: 16, Dropped: 15, OldestKeptAt: next.OccurredAt), await ExtentAsync(again));
        Assert.Equal(0, (await TrimAsync(again, Kept, Now.AddYears(1))).Value);
    }

    // Thousands of entries go in one statement, found through the index of their numbers, and what is left is
    // the newest run of what was recorded, each entry exactly as it was written.
    [Fact]
    public async Task One_statement_drops_thousands_of_entries_and_those_that_are_left_are_returned_unchanged()
    {
        const int Recorded = 5_250;
        await using var store = await TemporaryStore.CreateAsync();
        var entries = Enumerable.Range(1, Recorded).Select(number => Entry(Now.AddSeconds(number - Recorded), number)).ToArray();
        await AppendAsync(store, entries);

        var (trimmed, statements) = await WatchedAsync<IControlAuditRepository, Result<long, Error>>(
            store, repository => repository.TrimAsync(Kept, Now, CancellationToken.None));

        // The store ran the reading, and then one step under its write lock: the link of the last entry dropped
        // is kept where the chain of what is left starts, and one statement removes them all.
        var dropped = Recorded - Kept.Cap;
        Assert.Equal(dropped, trimmed.Value);
        Assert.Equal(5, statements.Count);
        Assert.Equal(("BEGIN IMMEDIATE", "COMMIT"), (statements[1], statements[4]));
        Assert.StartsWith("INSERT INTO control_audit_chain_start (id, sequence, link) SELECT 1, sequence, ", statements[2], StringComparison.Ordinal);
        var delete = Assert.Single(Deletes(statements));
        Assert.Equal(delete, statements[3]);
        Assert.Equal($"DELETE FROM control_audit_entries WHERE sequence <= {dropped}", delete);

        var held = await HeldAsync(store);
        Assert.Equal(Kept.Cap, held.Count);
        Assert.Equal(entries[dropped..].AsEnumerable().Reverse().Select(Fields), held.Select(Fields));
        Assert.Equal(new AuditTrailExtent(Recorded, dropped, entries[dropped].OccurredAt), await ExtentAsync(store));
        Assert.Equal([$"{dropped + 1}|{Recorded}|{Kept.Cap}"], await ByHandAsync(store, "SELECT MIN(sequence), MAX(sequence), COUNT(*) FROM control_audit_entries"));

        // What the trim asks by is the entry's number, which has an index, the one that keeps a number from
        // being used twice: there is none to add. The statement that removes is a search of that index, and
        // so is everything else the trim sends: nothing sorts the table, and nothing reads it from end to end.
        const string ByNumber = "control_audit_entries USING INDEX IX_control_audit_entries_sequence";
        const string ByNumberAlone = "control_audit_entries USING COVERING INDEX IX_control_audit_entries_sequence";
        Assert.Equal([$"SEARCH {ByNumber} (sequence<?)"], (await ByHandAsync(store, $"EXPLAIN QUERY PLAN {delete}")).Select(step => step.Split('|')[^1]));
        foreach (var statement in statements.Where(statement => statement is not ("BEGIN IMMEDIATE" or "COMMIT")))
        {
            var plan = (await ByHandAsync(store, $"EXPLAIN QUERY PLAN {statement}")).Select(step => step.Split('|')[^1]).ToList();
            Assert.NotEmpty(plan);
            Assert.All(
                plan.Where(step => step.Contains("control_audit_entries", StringComparison.Ordinal)),
                step => Assert.True(
                    step.StartsWith($"SEARCH {ByNumber} (", StringComparison.Ordinal) || step.StartsWith($"SEARCH {ByNumberAlone} (", StringComparison.Ordinal),
                    $"{step}, for: {statement}"));
            Assert.DoesNotContain(plan, step => step.Contains("TEMP B-TREE", StringComparison.Ordinal));
        }

        // The table has that index and the one its key makes, and no other.
        Assert.Equal(
            ["IX_control_audit_entries_sequence", "sqlite_autoindex_control_audit_entries_1"],
            await ByHandAsync(store, "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'control_audit_entries' ORDER BY name"));

        // Trimmed again, there is nothing to drop, and nothing is written.
        var (again, read) = await WatchedAsync<IControlAuditRepository, Result<long, Error>>(
            store, repository => repository.TrimAsync(Kept, Now, CancellationToken.None));
        Assert.Equal(0, again.Value);
        Assert.Empty(Deletes(read));
    }

    // Exactly at the limit: the store keeps what the model says is inside the window, to the millisecond.
    [Fact]
    public async Task An_entry_exactly_at_the_beginning_of_the_window_is_kept_and_one_a_millisecond_older_goes()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var tooOld = Entry(WindowStart - Millisecond, 1);
        var atTheLimit = Entry(WindowStart, 2);
        var young = Entry(Now, 3);
        await AppendAsync(store, tooOld, atTheLimit, young);

        var trimmed = await TrimAsync(store, Kept, Now);

        Assert.Equal(1, trimmed.Value);
        Assert.Equal(new[] { young, atTheLimit }.Select(Fields), (await HeldAsync(store)).Select(Fields));
        Assert.Equal(new AuditTrailExtent(Recorded: 3, Dropped: 1, OldestKeptAt: WindowStart), await ExtentAsync(store));
    }

    // "In doubt, an entry is kept." The window takes entries from the oldest on and stops at the first that is
    // inside it, so an entry that bears an old instant because the clock was wrong when it was recorded does
    // not take the entries before it, and is not taken itself until it is the oldest.
    [Fact]
    public async Task The_window_takes_from_the_oldest_and_stops_at_the_first_entry_inside_it()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var old = Entry(WindowStart.AddDays(-10), 1);
        var inside = Entry(Now.AddDays(-1), 2);
        var stamped1970 = Entry(DateTimeOffset.UnixEpoch, 3);
        var last = Entry(Now, 4);
        await AppendAsync(store, old, inside, stamped1970, last);

        Assert.Equal(1, (await TrimAsync(store, Kept, Now)).Value);
        Assert.Equal(new[] { last, stamped1970, inside }.Select(Fields), (await HeldAsync(store)).Select(Fields));

        // When the entry before it has left the window, both go.
        Assert.Equal(2, (await TrimAsync(store, Kept, Now.AddDays(29).AddHours(1))).Value);
        Assert.Equal(new[] { last }.Select(Fields), (await HeldAsync(store)).Select(Fields));
        Assert.Equal(new AuditTrailExtent(Recorded: 4, Dropped: 3, OldestKeptAt: Now), await ExtentAsync(store));
    }

    [Fact]
    public async Task Whichever_limit_is_reached_first_decides_on_the_store_as_in_the_model()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var outside = Enumerable.Range(1, 40).Select(number => Entry(WindowStart.AddDays(-1), number));
        var inside = Enumerable.Range(41, Kept.Cap - 10).Select(number => Entry(Now, number));
        await AppendAsync(store, [.. outside, .. inside]);

        // Thirty beyond the cap, forty outside the window: forty go.
        Assert.Equal(40, (await TrimAsync(store, Kept, Now)).Value);

        // Twenty-five more: fifteen beyond the cap, none outside the window: fifteen go.
        await AppendAsync(store, [.. Enumerable.Range(2_000, 25).Select(number => Entry(Now, number))]);
        Assert.Equal(15, (await TrimAsync(store, Kept, Now)).Value);

        var extent = await ExtentAsync(store);
        Assert.Equal((Kept.Cap + 55L, 55L, (long)Kept.Cap), (extent.Recorded, extent.Dropped, extent.Held));
    }

    // The trim's statements go to the store on the context's own connection, so inside a step that the context
    // has open they are part of that step, and are taken back with it.
    [Fact]
    public async Task A_trim_inside_a_step_that_is_taken_back_has_dropped_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entry(WindowStart.AddDays(-1), 1), Entry(Now, 2));

        var trimmed = await store.InScopeAsync<IServiceProvider, Result<long, Error>>(async services =>
        {
            await using var step = await services.GetRequiredService<SwitchBoardDbContext>().Database.BeginTransactionAsync();
            var dropped = await services.GetRequiredService<IControlAuditRepository>().TrimAsync(Kept, Now, CancellationToken.None);
            await step.RollbackAsync();
            return dropped;
        });

        Assert.Equal(1, trimmed.Value);
        Assert.Equal(new AuditTrailExtent(Recorded: 2, Dropped: 0, OldestKeptAt: WindowStart.AddDays(-1)), await ExtentAsync(store));
    }

    // SECURITY INVARIANT: what is read back from the store is input. A value in it that is no instant, or a
    // number that cannot be one, is answered as nothing and does not stop the trail from being read or
    // trimmed. The row that keeps the last number given refuses what is no number; here it is written by
    // someone who switched that check off first.
    [Fact]
    public async Task What_the_store_holds_is_read_as_input()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entry(WindowStart.AddDays(-1), 1), Entry(Now, 2));
        await ByHandAsync(store, "UPDATE control_audit_entries SET occurred_at = 'not an instant' WHERE sequence = 1");
        Assert.Equal(19, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, "UPDATE control_audit_chain_end SET sequence = 'many'"))).SqliteErrorCode);
        await store.WriteAroundTheChecksAsync("UPDATE control_audit_chain_end SET sequence = 'many'");
        Assert.Equal(["many|text"], await ByHandAsync(store, "SELECT sequence, typeof(sequence) FROM control_audit_chain_end"));

        var extent = await ExtentAsync(store);
        var trimmed = await TrimAsync(store, Kept, Now);

        Assert.Equal(new AuditTrailExtent(Recorded: 2, Dropped: 0, OldestKeptAt: null), extent);
        Assert.Equal(0, trimmed.Value);

        // A token whose ends are no instants is one of which nothing says that it died: it stays, and the
        // token beside it that did die long ago still goes.
        await AddAsync(store, Token(Now.AddDays(-400), revokedAt: Now.AddDays(-300), name: "dead"), Token(Now.AddDays(-400), revokedAt: Now.AddDays(-300), name: "garbled"));
        await ByHandAsync(store, "UPDATE access_tokens SET revoked_at = 'long ago', expires_at = 9e30 WHERE name = 'garbled'");

        var removed = await store.InScopeAsync<IAccessTokenRepository, Result<int, Error>>(
            repository => repository.RemoveDeadAsync(DeadTokenRetention.Default, Now, CancellationToken.None));

        Assert.Equal(1, removed.Value);
        Assert.Equal(["garbled|text|real"], await ByHandAsync(store, "SELECT name, typeof(revoked_at), typeof(expires_at) FROM access_tokens"));
    }

    // ---- the store that refuses ----------------------------------------------------------------------------------

    // A store that is held is the failure a trim is most likely to meet: another program has it for a write.
    // Sent as the daemon sends it, the trim comes back as a value that says so, and nothing has gone. It waits
    // for the store as long as the upkeep waits, five seconds, and not the half minute a statement is given
    // otherwise: nothing waits on a trim, and the next one is a day away.
    [Fact]
    public async Task A_store_that_is_held_makes_a_trim_a_failure_and_not_an_exception_and_drops_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var now = RightNow();
        await AppendAsync(store, Entry(now.AddDays(-400), 1), Entry(now, 2));
        await AddAsync(store, Token(now.AddDays(-300), revokedAt: now.AddDays(-200)));

        await using var holder = new SqliteConnection($"Data Source={store.DatabasePath}");
        await holder.OpenAsync();
        await using (var hold = holder.CreateCommand())
        {
            hold.CommandText = "BEGIN IMMEDIATE";
            await hold.ExecuteNonQueryAsync();
        }

        var waited = Stopwatch.StartNew();
        var trimmed = await TrimThroughTheBusAsync(store);
        waited.Stop();

        var auditRefused = Assert.IsType<StoreUnavailableError>(trimmed.Error);
        Assert.Equal("The audit trail was not trimmed: the store is held by something else, and did not come free in time (SQLite result code 5).", auditRefused.Message);
        Assert.InRange(waited.Elapsed, TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(20));

        // The tokens are refused the same way. The wait here is this test's own, a second.
        var tokens = await store.InScopeAsync<IServiceProvider, Result<int, Error>>(services =>
        {
            services.GetRequiredService<SwitchBoardDbContext>().Database.SetCommandTimeout(TimeSpan.FromSeconds(1));
            return services.GetRequiredService<IAccessTokenRepository>().RemoveDeadAsync(DeadTokenRetention.Default, now, CancellationToken.None);
        });
        var tokensRefused = Assert.IsType<StoreUnavailableError>(tokens.Error);
        Assert.Equal("Dead access tokens were not removed: the store is held by something else, and did not come free in time (SQLite result code 5).", tokensRefused.Message);

        await using (var release = holder.CreateCommand())
        {
            release.CommandText = "ROLLBACK";
            await release.ExecuteNonQueryAsync();
        }

        Assert.Equal(new AuditTrailExtent(Recorded: 2, Dropped: 0, OldestKeptAt: now.AddDays(-400)), await ExtentAsync(store));
        Assert.Single(await TokensAsync(store));

        // Free again, the same trim does what it could not.
        Assert.Equal(new StoreTrimSummary(AuditEntriesDropped: 1, AccessTokensRemoved: 1, JournalCutBack: true), (await TrimThroughTheBusAsync(store)).Value);
    }

    [Fact]
    public async Task Through_the_bus_a_store_that_refuses_is_answered_as_a_failure_and_not_thrown()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await ByHandAsync(store, "ALTER TABLE control_audit_entries RENAME TO somewhere_else");

        var trimmed = await TrimThroughTheBusAsync(store);

        var refused = Assert.IsType<StoreUnavailableError>(trimmed.Error);
        Assert.Equal("The audit trail was not trimmed: the store refused (SQLite result code 1).", refused.Message);
        Assert.DoesNotContain("somewhere_else", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("no such table", refused.Message, StringComparison.Ordinal);
    }

    // ---- dead access tokens --------------------------------------------------------------------------------------

    // SECURITY INVARIANT: a token that is still valid is never removed. Every token here is decided by the
    // model, and the store removes exactly the ones it names and leaves every other as it was.
    [Fact]
    public async Task Dead_tokens_go_in_one_statement_and_every_other_token_is_left_as_it_was()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var kept = DeadTokenRetention.Default.Period;
        var used = Token(Now.AddDays(-20), TimeSpan.FromDays(90), name: "valid and in use");
        used.RecordUse(Now.AddMinutes(-7));
        AccessToken[] stay =
        [
            Token(Now.AddYears(-6), name: "never expires"),
            used,
            Token(Now.AddDays(-100), TimeSpan.FromDays(90), name: "expired ten days ago"),
            Token(Now - kept - TimeSpan.FromDays(30), TimeSpan.FromDays(30), name: "expired exactly a period ago"),
            Token(Now.AddDays(-301), revokedAt: Now.AddDays(-1), name: "revoked yesterday"),
            Token(Now.AddDays(-302), revokedAt: Now - kept, name: "revoked exactly a period ago"),
            Token(Now.AddDays(-50), TimeSpan.FromDays(3650), name: "expires in ten years"),
        ];
        AccessToken[] go =
        [
            Token(Now - kept - TimeSpan.FromDays(30) - Millisecond, TimeSpan.FromDays(30), name: "expired a millisecond too long ago"),
            Token(Now.AddDays(-300), revokedAt: Now - kept - Millisecond, name: "revoked a millisecond too long ago"),
            Token(Now.AddYears(-3), TimeSpan.FromDays(7), name: "expired years ago"),
            Token(Now.AddYears(-3), TimeSpan.FromDays(3650), revokedAt: Now.AddYears(-2), name: "revoked years ago, not yet expired"),
            Token(Now.AddYears(-3), TimeSpan.FromDays(7), revokedAt: Now.AddDays(-1), name: "expired years ago, revoked yesterday"),
        ];
        await AddAsync(store, [.. stay, .. go]);
        await AppendAsync(store, Entry(Now, 0));
        Assert.All(stay, token => Assert.False(DeadTokenRetention.Default.Removes(token, Now), token.Name.Value));
        Assert.All(go, token => Assert.True(DeadTokenRetention.Default.Removes(token, Now), token.Name.Value));

        var (removed, statements) = await WatchedAsync<IAccessTokenRepository, Result<int, Error>>(
            store, repository => repository.RemoveDeadAsync(DeadTokenRetention.Default, Now, CancellationToken.None));

        // The store ran two statements for it: the reading, and the one that removed them all.
        Assert.Equal(go.Length, removed.Value);
        Assert.Equal(2, statements.Count);
        Assert.Single(Deletes(statements));
        Assert.Equal(stay.OrderBy(token => token.IssuedAt).Select(Fields), (await TokensAsync(store)).Select(Fields));

        // What decides whether a token is dead is all that was read of the tokens: not a name, not a digest.
        Assert.StartsWith("SELECT", statements[0], StringComparison.Ordinal);
        Assert.Contains("expires_at", statements[0], StringComparison.Ordinal);
        Assert.Contains("revoked_at", statements[0], StringComparison.Ordinal);
        Assert.DoesNotContain("secret_digest", statements[0], StringComparison.Ordinal);
        Assert.DoesNotContain("name", statements[0], StringComparison.Ordinal);

        // Nothing of the audit trail is touched by it.
        Assert.Equal(new AuditTrailExtent(Recorded: 1, Dropped: 0, OldestKeptAt: Now), await ExtentAsync(store));

        // Asked again, nothing is dead that long, and nothing is written.
        var (again, read) = await WatchedAsync<IAccessTokenRepository, Result<int, Error>>(
            store, repository => repository.RemoveDeadAsync(DeadTokenRetention.Default, Now, CancellationToken.None));
        Assert.Equal(0, again.Value);
        Assert.StartsWith("SELECT", Assert.Single(read), StringComparison.Ordinal);
    }

    // The identities of what goes travel as one value, so one statement takes them however many they are: here
    // more than a statement of this store can have parameters, which is what naming each one would have needed.
    [Fact]
    public async Task More_dead_tokens_than_a_statement_has_parameters_still_go_in_one_statement()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var mostParameters = (await ByHandAsync(store, "PRAGMA compile_options"))
            .Where(option => option.StartsWith("MAX_VARIABLE_NUMBER=", StringComparison.Ordinal))
            .Select(option => int.Parse(option.Split('=')[1], System.Globalization.CultureInfo.InvariantCulture))
            .Single();
        var dead = mostParameters + 234;
        var valid = Token(Now.AddDays(-1), TimeSpan.FromDays(90));
        await AddAsync(store, valid);

        // Written by hand, in the shape the store gives a token, because issuing this many one at a time would
        // take the test longer than everything else in it.
        await ByHandAsync(
            store,
            """
            WITH RECURSIVE numbered(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbered WHERE n < @count)
            INSERT INTO access_tokens (id, name, permissions, secret_digest, issued_at, revoked_at)
            SELECT printf('%08X-0000-7000-8000-%012X', n, n), 'script-' || n, 1, randomblob(32), @issuedAt, @revokedAt FROM numbered
            """,
            ("@count", dead),
            ("@issuedAt", Now.AddDays(-400).ToUnixTimeMilliseconds()),
            ("@revokedAt", Now.AddDays(-200).ToUnixTimeMilliseconds()));
        Assert.Equal(dead + 1, (await TokensAsync(store)).Count);

        var (removed, statements) = await WatchedAsync<IAccessTokenRepository, Result<int, Error>>(
            store, repository => repository.RemoveDeadAsync(DeadTokenRetention.Default, Now, CancellationToken.None));

        Assert.Equal(dead, removed.Value);
        Assert.Equal(2, statements.Count);
        Assert.Single(Deletes(statements));
        Assert.Equal(Fields(valid), Fields(Assert.Single(await TokensAsync(store))));
    }

    // ---- the whole of it, through the started bus ----------------------------------------------------------------

    // The trim as the daemon's trimmer sends it: the message, the generated pipeline, the settings as they come,
    // the real store. What the audit trail says of a token that was removed stays, the journal is cut back, and
    // the trim leaves no audit entry of its own.
    [Fact]
    public async Task A_trim_through_the_bus_drops_what_is_due_cuts_the_journal_back_and_is_not_audited()
    {
        await using var store = await TemporaryStore.CreateAsync();

        // A connection of the test's own, held open and kept out of the pool. SQLite deletes a store's journal
        // when the last connection to it closes, and every test here closes every pooled connection of the
        // process when it ends: without this, another test ending at the wrong moment empties the journal
        // this one is about to measure.
        await using var held = new SqliteConnection($"Data Source={store.DatabasePath};Pooling=False");
        await held.OpenAsync();
        var now = RightNow();
        var dead = Token(now.AddDays(-400), revokedAt: now.AddDays(-91), name: "gone");
        var valid = Token(now.AddDays(-400), name: "stays");
        await AddAsync(store, dead, valid);
        var longAgo = ControlAuditEntry.Record(
            ControlAuditEntryId.New(now.AddDays(-366)), now.AddDays(-366), Actor.ForAccessToken(dead.Id, "gone").Value, new ControlAction(ControlActionKind.SelectProxy, "Exit", "seattle"), ControlOutcome.Succeeded, null);
        var lately = ControlAuditEntry.Record(
            ControlAuditEntryId.New(now.AddDays(-364)), now.AddDays(-364), Actor.ForAccessToken(dead.Id, "gone").Value, new ControlAction(ControlActionKind.SelectProxy, "Exit", "tokyo"), ControlOutcome.Succeeded, null);
        await AppendAsync(store, longAgo, lately);
        Assert.True(JournalBytes(store) > 0, "Nothing was waiting in the journal, so cutting it back would show nothing.");

        var trimmed = await TrimThroughTheBusAsync(store);

        Assert.Equal(new StoreTrimSummary(AuditEntriesDropped: 1, AccessTokensRemoved: 1, JournalCutBack: true), trimmed.Value);
        Assert.Equal(0, JournalBytes(store));
        Assert.Equal(Fields(valid), Fields(Assert.Single(await TokensAsync(store))));

        // The trail's own answer says what it dropped, and the entry that names the token that is gone is whole.
        var trail = (await store.RequestAsync(new GetRecentControlAudit(50))).Value;
        Assert.Equal(1, trail.Dropped);
        Assert.Equal(lately.OccurredAt, trail.OldestKeptAt);
        var entry = Assert.Single(trail.Entries);
        Assert.Equal((lately.Id.Value, new ActorDto(ActorKind.AccessToken, dead.Id.Value, "gone"), "tokyo"), (entry.Id, entry.Actor, entry.RequestedValue));

        // Not audited: two entries were recorded before the trim, and two is still all that ever were.
        Assert.Equal(2, (await ExtentAsync(store)).Recorded);

        // A day on which there is nothing to remove: nothing is said to the store, and the journal is left alone.
        await AppendAsync(store, Entry(now, 1));
        var waiting = JournalBytes(store);
        Assert.True(waiting > 0);

        Assert.Same(StoreTrimSummary.Nothing, (await TrimThroughTheBusAsync(store)).Value);
        Assert.Equal(waiting, JournalBytes(store));
        Assert.Equal(3, (await ExtentAsync(store)).Recorded);
    }

    // The trimmer the module brings, run as the daemon's host runs it: it trims as it starts, by sending the
    // message on the bus, and stops when it is told to.
    [Fact]
    public async Task The_trimmer_the_platform_brings_trims_as_it_starts_and_stops_when_told()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var now = RightNow();
        await AppendAsync(store, Entry(now.AddDays(-400), 1), Entry(now, 2));
        using var stopping = new CancellationTokenSource();

        var running = await store.InScopeAsync<IStoreTrimmer, Task>(trimmer => Task.FromResult(trimmer.RunAsync(stopping.Token)));
        for (var waited = 0; (await ExtentAsync(store)).Dropped == 0 && waited < 10_000; waited += 20)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(20));
        }

        Assert.Equal(new AuditTrailExtent(Recorded: 2, Dropped: 1, OldestKeptAt: (await HeldAsync(store))[0].OccurredAt), await ExtentAsync(store));
        Assert.False(running.IsCompleted);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    /// <summary>Every line the composition logs, whoever wrote it: the handler, the trimmer, or the bus itself.</summary>
    private sealed class Log : ILoggerProvider
    {
        private readonly ConcurrentQueue<(string Category, LogLevel Level, string Text)> _lines = new();

        public IReadOnlyList<(string Category, LogLevel Level, string Text)> Lines => [.. _lines];

        public ILogger CreateLogger(string categoryName) => new Writer(categoryName, _lines);

        public void Dispose()
        {
        }

        private sealed class Writer(string category, ConcurrentQueue<(string Category, LogLevel Level, string Text)> lines) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                lines.Enqueue((category, logLevel, formatter(state, exception)));
        }
    }

    // What a person reading the daemon's log sees of a trim, with the real bus between the trimmer and the
    // handler: one line when something was removed, and one line when the store refused. The bus writes a line
    // of its own for a handler that throws, which is why a refusal comes back as a value: it is said once.
    [Fact]
    public async Task Run_as_the_daemon_runs_it_a_trim_is_said_once_whether_it_removed_something_or_was_refused()
    {
        var parent = Directory.CreateTempSubdirectory("switchboard-integration-tests-").FullName;
        var log = new Log();
        var engine = new StubEngine();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(log);
        builder.Logging.SetMinimumLevel(LogLevel.Information);

        // As the daemon sets its log up: the store's own account of each statement is not in it.
        builder.Logging.AddFilter("Microsoft.EntityFrameworkCore", LogLevel.Warning);
        builder.Services.AddSwitchBoard();
        builder.Services.Configure<StorageOptions>(options => options.DataDirectory = Path.Combine(parent, "data"));
        builder.Services.AddSingleton<IProxyGroupRepository>(engine);
        builder.Services.AddSingleton<IEngineGateway>(engine);
        using var host = builder.Build();
        try
        {
            await host.StartAsync();
            var now = RightNow();
            await using (var scope = host.Services.CreateAsyncScope())
            {
                await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync(CancellationToken.None);

                // Recorded as a program records them, each linked to the one before: the trimmer has the trail
                // verified in the step that trims it, and a trail that does not verify is said too.
                var trail = scope.ServiceProvider.GetRequiredService<IControlAuditRepository>();
                foreach (var entry in new[] { Entry(now.AddDays(-400), 1), Entry(now.AddDays(-399), 2), Entry(now, 3) })
                {
                    await trail.AppendAsync(entry, CancellationToken.None);
                }
            }

            async Task<IReadOnlyList<(string Category, LogLevel Level, string Text)>> SaidByATrimAsync(string beginning)
            {
                var before = log.Lines.Count;
                using var stopping = new CancellationTokenSource();
                var running = host.Services.GetRequiredService<IStoreTrimmer>().RunAsync(stopping.Token);
                for (var waited = 0; !log.Lines.Skip(before).Any(line => line.Text.StartsWith(beginning, StringComparison.Ordinal)) && waited < 10_000; waited += 20)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(20));
                }

                // A moment more, for a second line that should not come.
                await Task.Delay(TimeSpan.FromMilliseconds(200));
                Assert.False(running.IsCompleted);
                await stopping.CancelAsync();
                await running.WaitAsync(TimeSpan.FromSeconds(30));
                return [.. log.Lines.Skip(before)];
            }

            var said = await SaidByATrimAsync("The store was trimmed.");
            Assert.True(said.Count == 1, string.Join("\n", said));
            var removed = Assert.Single(said);
            Assert.Equal(
                (typeof(TrimStore).FullName, LogLevel.Information, "The store was trimmed. 2 audit entries were dropped, being older than 365 days or beyond the newest 100000; 0 access tokens were removed, having been dead for more than 90 days. The store's journal was cut back."),
                removed);

            await using (var connection = new SqliteConnection($"Data Source={Path.Combine(parent, "data", SwitchBoardStorage.DatabaseFileName)}"))
            {
                await connection.OpenAsync();
                await using var rename = connection.CreateCommand();
                rename.CommandText = "ALTER TABLE control_audit_entries RENAME TO somewhere_else";
                await rename.ExecuteNonQueryAsync();
            }

            var refused = Assert.Single(await SaidByATrimAsync("The store was not trimmed"));
            Assert.Equal(
                ("SwitchBoard.Platform.Application.Storage.StoreTrimmer", LogLevel.Warning, "The store was not trimmed, or not all of it: The audit trail was not trimmed: the store refused (SQLite result code 1). It is tried again in 24 hours."),
                refused);
        }
        finally
        {
            await host.StopAsync();
            StorePools.CloseFor(Path.Combine(parent, "data", SwitchBoardStorage.DatabaseFileName));
            Directory.Delete(parent, recursive: true);
        }
    }

    // Only a program that stays up trims. A command that runs and ends leaves what is due where it is.
    [Fact]
    public async Task The_command_trims_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var now = RightNow();
        var dead = Token(now.AddDays(-400), revokedAt: now.AddDays(-300), name: "long-dead");
        await AddAsync(store, dead);
        await AppendAsync(store, Entry(now.AddDays(-800), 1));
        using var output = new StringWriter();
        using var error = new StringWriter();

        var listed = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "platform", "access", "token", "list"], output, error);
        var shown = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "network", "recovery", "mode", "show"], output, error);

        Assert.Equal((0, 0), (listed, shown));
        Assert.Contains(dead.Id.ToString(), output.ToString(), StringComparison.Ordinal);
        Assert.Equal(Fields(dead), Fields(Assert.Single(await TokensAsync(store))));
        Assert.Equal(new AuditTrailExtent(Recorded: 1, Dropped: 0, OldestKeptAt: now.AddDays(-800)), await ExtentAsync(store));
    }
}
