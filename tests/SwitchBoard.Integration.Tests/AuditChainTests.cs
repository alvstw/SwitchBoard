using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SwitchBoard.Cli;
using SwitchBoard.Composition;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;
using SQLitePCL;
using Wolverine;
using Xunit.Abstractions;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The audit trail's chain on a real SQLite file: what the store itself does, which no fake can show. The rule
/// is tested on the model, and the use cases on their handlers; here it is that an entry is linked to the one
/// that really stands before it whichever program appended it, that each kind of break made around the model
/// is found and named, that a trim leaves the chain checkable, that a store is made with the chain in it and
/// gives every entry its number itself, and what one walk along a trail at its cap costs.
/// </summary>
public sealed class AuditChainTests(ITestOutputHelper output)
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, 123, TimeSpan.Zero);
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "operator");

    /// <summary>The shortest window and the smallest cap, so that a trail beyond either is quick to make.</summary>
    private static readonly AuditRetention Kept = AuditRetention.Create(ControlAuditConsts.LowestRetentionDays, ControlAuditConsts.LowestCap).Value;

    /// <summary>Everything of an entry but its number, as the store names it.</summary>
    private const string Columns = "occurred_at, actor_kind, actor_token_id, actor_name, action, target, previous_value, requested_value, outcome, reason, id, link, request_id, operation_id, encoding_version";

    private const string Links = "SELECT group_concat(sequence || ':' || CASE WHEN typeof(link) = 'blob' THEN lower(hex(link)) ELSE typeof(link) END, ' ') FROM (SELECT sequence, link FROM control_audit_entries ORDER BY sequence)";

    /// <summary>The chain's older end: the number and the link of the last entry dropped. No row, where nothing was dropped.</summary>
    private const string Start = "SELECT sequence || ':' || lower(hex(link)) FROM control_audit_chain_start";

    /// <summary>The chain's newer end: the last number given. No row, where nothing was appended.</summary>
    private const string End = "SELECT sequence FROM control_audit_chain_end";

    private const string Sequences = "SELECT group_concat(sequence, ',') FROM (SELECT sequence FROM control_audit_entries ORDER BY sequence)";

    /// <summary>What SQLite answers a write with that one of a table's own rules refuses: a check, a column that must hold something, a number in use.</summary>
    private const int RefusedByTheTable = 19;

    // ---- made-up entries, in the shapes real ones have ------------------------------------------------------------

    /// <summary>An entry in one of the shapes the trail really holds: by a token or by the operator, done, refused, or failed, in more than one script.</summary>
    private static ControlAuditEntry Entry(int number, DateTimeOffset? occurredAt = null)
    {
        var at = occurredAt ?? Now.AddSeconds(number);
        var actor = (number % 3) switch
        {
            0 => Actor.ForAccessToken(new AccessTokenId(Guid.CreateVersion7(at)), $"dashboard-{number}").Value,
            1 => Actor.ForLocalOperator("operator").Value,
            _ => Actor.ForAccessToken(new AccessTokenId(Guid.CreateVersion7(at)), "status widget").Value,
        };
        var (kind, target, value, previous) = (number % 4) switch
        {
            0 => (ControlActionKind.SelectProxy, "Exit", (string?)$"proxy-{number}", (string?)$"proxy-{number - 1}"),
            1 => (ControlActionKind.IssueAccessToken, $"token-{number}", "Observe, Control", null),
            2 => (ControlActionKind.SetRecoveryMode, "recovery mode", "Watch", "Off"),
            _ => (ControlActionKind.SelectProxy, "出口", $"東京-{number} ✈", "大阪"),
        };
        var (outcome, reason) = (number % 5) switch
        {
            3 => (ControlOutcome.Rejected, (string?)$"'proxy-{number}' is not a member of proxy group 'Exit'."),
            4 => (ControlOutcome.Failed, "The engine's controller could not be reached."),
            _ => (ControlOutcome.Succeeded, null),
        };

        return ControlAuditEntry.Record(ControlAuditEntryId.New(at), at, actor, new ControlAction(kind, target, value).WithPreviousValue(previous), outcome, reason);
    }

    private static ControlAuditEntry[] Entries(int from, int count, DateTimeOffset? occurredAt = null) =>
        [.. Enumerable.Range(from, count).Select(number => Entry(number, occurredAt))];

    private static AuditTrailIntegrity Intact(long entries) => new(entries, null);

    private static AuditTrailIntegrity Broken(long checkedBefore, long sequence, AuditBreakKind kind) => new(checkedBefore, new AuditBreak(sequence, kind));

    // ---- the store, asked as the handlers ask it, and by hand ----------------------------------------------------

    /// <summary>Appends as a program does: through the repository, each entry as one message would.</summary>
    private static async Task AppendAsync(TemporaryStore store, params ControlAuditEntry[] entries)
    {
        foreach (var entry in entries)
        {
            await store.InScopeAsync<IControlAuditRepository>(repository => repository.AppendAsync(entry, CancellationToken.None));
        }
    }

    private static async Task<AuditTrailIntegrity> WalkAsync(TemporaryStore store) =>
        (await store.InScopeAsync<IControlAuditRepository, Result<AuditTrailIntegrity, Error>>(repository => repository.VerifyAsync(CancellationToken.None))).Value;

    private static Task<Result<long, Error>> TrimAsync(TemporaryStore store, DateTimeOffset now) =>
        store.InScopeAsync<IControlAuditRepository, Result<long, Error>>(repository => repository.TrimAsync(Kept, now, CancellationToken.None));

    private static Task<AuditTrailExtent> ExtentAsync(TemporaryStore store) =>
        store.InScopeAsync<IControlAuditRepository, AuditTrailExtent>(repository => repository.GetExtentAsync(CancellationToken.None));

    /// <summary>What the trail holds, oldest first, as the trail's own reading returns it.</summary>
    private static async Task<List<ControlAuditEntry>> HeldAsync(TemporaryStore store) =>
        [.. (await store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(repository => repository.GetRecentAsync(int.MaxValue, CancellationToken.None))).Reverse()];

    private static Task<List<string>> ByHandAsync(TemporaryStore store, string sql, params (string Name, object Value)[] values) => ByHandAsync(store.DatabasePath, sql, values);

    private static async Task<List<string>> ByHandAsync(string databasePath, string sql, params (string Name, object Value)[] values)
    {
        await using var connection = new SqliteConnection($"Data Source={databasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in values)
        {
            command.Parameters.AddWithValue(name, value);
        }

        var rows = new List<string>();
        await using var reader = await command.ExecuteReaderAsync();
        do
        {
            while (await reader.ReadAsync())
            {
                rows.Add(string.Join('|', Enumerable.Range(0, reader.FieldCount).Select(column => reader.IsDBNull(column) ? "NULL" : Convert.ToString(reader.GetValue(column), CultureInfo.InvariantCulture))));
            }
        }
        while (await reader.NextResultAsync());

        return rows;
    }

    private static async Task<string> LinksAsync(TemporaryStore store) => (await ByHandAsync(store, Links)).Single();

    // The connections these tests open by hand, and those of a composition they made themselves, are closed by
    // the store they are to, and not all the connections of the process at once: other tests run meanwhile,
    // and a store whose last connection is closed under it loses its journal.
    private static void CloseConnectionsTo(string databasePath)
    {
        using var one = new SqliteConnection($"Data Source={databasePath}");
        SqliteConnection.ClearPool(one);
    }

    private static void CloseConnectionsOf(IHost host)
    {
        using var one = new SqliteConnection(host.Services.GetRequiredService<SwitchBoardStorage>().ConnectionString);
        SqliteConnection.ClearPool(one);
    }

    /// <summary>Puts the entries at two numbers in each other's place: everything of each but its number, its link with it.</summary>
    private static Task SwapAsync(TemporaryStore store, long first, long second) => ByHandAsync(
        store,
        $"""
        BEGIN IMMEDIATE;
        CREATE TEMP TABLE moved AS SELECT * FROM control_audit_entries WHERE sequence IN (@first, @second);
        DELETE FROM control_audit_entries WHERE sequence IN (@first, @second);
        INSERT INTO control_audit_entries (sequence, {Columns}) SELECT CASE sequence WHEN @first THEN @second ELSE @first END, {Columns} FROM moved;
        DROP TABLE moved;
        COMMIT;
        """,
        ("@first", first),
        ("@second", second));

    /// <summary>
    /// Writes entry 8 of a trail of twelve around the model, one way after another, and has the trail walked
    /// after each: every way is to be found as the same kind of break at that entry. Between two of them the
    /// entry is put back as it was recorded, and the trail is seen to verify again, so that each is found by
    /// itself. They share one store, because a store costs more to make than everything that is done to it here.
    /// </summary>
    /// <param name="waysToWriteIt">What is written, and how it is said when it is not found.</param>
    /// <param name="kind">The kind of break each is to be found as.</param>
    /// <param name="aroundTheChecks">
    /// Whether what is written is something the table itself refuses. Then each is first seen to be refused,
    /// and then written as someone writes it who has switched the table's checks off.
    /// </param>
    private static async Task EachIsFoundAtEntryEightAsync(IEnumerable<(string What, string Change)> waysToWriteIt, AuditBreakKind kind, bool aroundTheChecks = false)
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        await ByHandAsync(store, "CREATE TABLE as_recorded AS SELECT * FROM control_audit_entries WHERE sequence = 8");
        Assert.Equal(Intact(12), await WalkAsync(store));

        foreach (var (what, change) in waysToWriteIt)
        {
            // Entry 8 was refused, by a token: it has a value in every column.
            if (aroundTheChecks)
            {
                var refused = await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, $"UPDATE control_audit_entries SET {change} WHERE sequence = 8"));
                Assert.True(refused.SqliteErrorCode == RefusedByTheTable, $"With {what}: the table answered {refused.SqliteErrorCode}.");
                await store.WriteAroundTheChecksAsync($"UPDATE control_audit_entries SET {change} WHERE sequence = 8");
            }
            else
            {
                Assert.Equal(["1"], await ByHandAsync(store, $"UPDATE control_audit_entries SET {change} WHERE sequence = 8 RETURNING 1"));
            }

            var found = await WalkAsync(store);
            Assert.True(Broken(7, 8, kind) == found, $"With {what}: {found}.");

            await ByHandAsync(store, $"UPDATE control_audit_entries SET ({Columns}) = (SELECT {Columns} FROM as_recorded) WHERE sequence = 8");
            Assert.True(Intact(12) == await WalkAsync(store), $"After {what} was put back as it was recorded.");
        }
    }

    /// <summary>
    /// Does a piece of work on the store as one message does it, and answers with it every statement SQLite
    /// itself ran for it. A value that was handed to a statement is written into it.
    /// </summary>
    private static Task<(TResult Result, List<string> Statements)> WatchedAsync<TService, TResult>(TemporaryStore store, Func<TService, Task<TResult>> work)
        where TService : notnull => store.InScopeAsync<IServiceProvider, (TResult, List<string>)>(async services =>
        {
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
                raw.sqlite3_trace(connection, (strdelegate_trace?)null, null);
                await database.CloseConnectionAsync();
            }
        });

    /// <summary>The chain as the model makes it from what the trail's own reading returns, to hold the store's links to.</summary>
    private static string Chained(IEnumerable<ControlAuditEntry> oldestFirst, long after = 0, AuditLink? from = null)
    {
        var before = from ?? AuditLink.Origin;
        var links = new List<string>();
        foreach (var entry in oldestFirst)
        {
            before = before.Then(++after, entry.Content);
            links.Add($"{after}:{before}");
        }

        return string.Join(' ', links);
    }

    // ---- every entry is linked to the one before it ---------------------------------------------------------------

    // SECURITY INVARIANT: an entry is linked to the entry that stands before it, whichever program recorded
    // either. Here three programs write one trail in turn: two compositions over one store, as the daemon and
    // a second program are, and the command itself. The links the store holds are the ones the model makes of
    // the entries as they are read back.
    [Fact]
    public async Task Entries_recorded_by_more_than_one_program_are_one_chain()
    {
        await using var daemon = await TemporaryStore.CreateAsync();
        await using var other = await TemporaryStore.OpenAsync(daemon.DataDirectory);
        using var said = new StringWriter();

        await daemon.RequestAsync(new IssueAccessToken("dashboard", AccessPermissions.Observe, TimeSpan.FromDays(1), Operator));
        await other.RequestAsync(new SelectProxy("Exit", "seattle", Operator));
        Assert.Equal(0, await SwitchBoardCli.RunAsync(["--data-dir", daemon.DataDirectory, "network", "recovery", "mode", "set", "Watch"], said, said));
        await other.RequestAsync(new SelectProxy("Exit", "paris", Operator));
        await AppendAsync(daemon, Entries(5, 3));
        Assert.Equal(0, await SwitchBoardCli.RunAsync(["--data-dir", daemon.DataDirectory, "platform", "access", "token", "issue", "--name", "script", "--permission", "Observe"], said, said));
        await AppendAsync(other, Entries(9, 2));
        await daemon.RequestAsync(new SelectProxy("Exit", "tokyo", Operator));

        var held = await HeldAsync(other);

        Assert.Equal(11, held.Count);
        Assert.Equal(Intact(11), await WalkAsync(daemon));
        Assert.Equal(Intact(11), await WalkAsync(other));
        Assert.Equal(Chained(held), await LinksAsync(daemon));
        Assert.Equal(["1|11|11"], await ByHandAsync(daemon, "SELECT MIN(sequence), MAX(sequence), COUNT(*) FROM control_audit_entries"));

        // The chain's two ends, as the store keeps them: eleven numbers were given, and nothing was dropped.
        Assert.Equal(["11"], await ByHandAsync(daemon, End));
        Assert.Empty(await ByHandAsync(daemon, Start));
    }

    // The numbering the trail's dropped count rests on has no gap: an append that the store refuses, for an id
    // that is already there, takes no number and leaves no half of an entry behind.
    [Fact]
    public async Task An_append_that_the_store_refuses_leaves_nothing_behind_and_the_chain_goes_on()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var twice = Entry(2);
        await AppendAsync(store, Entry(1), twice);

        var again = ControlAuditEntry.Record(twice.Id, Now, Actor.ForLocalOperator("operator").Value, new ControlAction(ControlActionKind.SelectProxy, "Exit", "x"), ControlOutcome.Succeeded, null);
        await Assert.ThrowsAsync<DbUpdateException>(() => AppendAsync(store, again));
        await AppendAsync(store, Entry(3));

        Assert.Equal(["1,2,3"], await ByHandAsync(store, Sequences));
        Assert.Equal(["3"], await ByHandAsync(store, End));
        Assert.Equal(Intact(3), await WalkAsync(store));
        Assert.Equal(new AuditTrailExtent(Recorded: 3, Dropped: 0, OldestKeptAt: Now.AddSeconds(1)), await ExtentAsync(store));
    }

    // What an append costs the store: one step under its write lock, in which the last number given and the
    // newest link are read, the entry is written once, with its number and its link, and the row that keeps
    // the last number given is replaced.
    [Fact]
    public async Task An_append_is_one_step_under_the_stores_write_lock()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entry(1));

        var (_, statements) = await WatchedAsync<IControlAuditRepository, bool>(store, async repository =>
        {
            await repository.AppendAsync(Entry(2), CancellationToken.None);
            return true;
        });

        // The lock is taken before anything is read, and given up after the last number given is kept. Between
        // the two the store is asked once, the entry is written once, and the number it was given is kept once.
        Assert.StartsWith("BEGIN IMMEDIATE", statements[0], StringComparison.Ordinal);
        Assert.StartsWith("COMMIT", statements[^1], StringComparison.Ordinal);
        var read = Assert.Single(statements, statement => statement.StartsWith("SELECT", StringComparison.Ordinal));
        var written = Assert.Single(statements, statement => statement.StartsWith("INSERT INTO \"control_audit_entries\"", StringComparison.Ordinal));
        var kept = Assert.Single(statements, statement => statement.StartsWith("INSERT INTO control_audit_chain_end (id, sequence) VALUES (1, 2) ON CONFLICT", StringComparison.Ordinal));
        Assert.True(statements.IndexOf(read) < statements.IndexOf(written) && statements.IndexOf(written) < statements.IndexOf(kept), string.Join("\n", statements));

        // The entry is written whole, its number and its link with it: nothing of it is written afterwards,
        // nothing else is written, and the store is not asked to generate anything.
        Assert.Contains("\"sequence\"", written, StringComparison.Ordinal);
        Assert.Contains("\"link\"", written, StringComparison.Ordinal);
        Assert.DoesNotContain("RETURNING", written, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(statements, statement => statement.StartsWith("UPDATE", StringComparison.Ordinal) || statement.StartsWith("DELETE", StringComparison.Ordinal));
        Assert.Equal(2, statements.Count(statement => statement.StartsWith("INSERT", StringComparison.Ordinal)));

        // What it reads, it finds through a key or at the end of the index of the numbers: not by reading the
        // trail, however long that is.
        var plan = (await ByHandAsync(store, $"EXPLAIN QUERY PLAN {read}")).Select(step => step.Split('|')[^1]).ToList();
        Assert.DoesNotContain(plan, step => step.StartsWith("SCAN control_audit", StringComparison.Ordinal) || step.Contains("TEMP B-TREE", StringComparison.Ordinal));
        Assert.Equal(Intact(2), await WalkAsync(store));
    }

    // SECURITY INVARIANT: a link is never made from an entry that is no longer the newest. Here one program is
    // in the middle of appending, its entry written and its step not yet ended, when another begins to append.
    // The second waits for the first, and then links its entry to the one the first wrote. Had it read the
    // newest link before waiting, it would have linked to the entry before that, and the trail would not verify.
    [Fact]
    public async Task An_append_waits_for_the_one_before_it_and_links_to_what_that_one_wrote()
    {
        await using var daemon = await TemporaryStore.CreateAsync();
        await using var command = await TemporaryStore.OpenAsync(daemon.DataDirectory);
        await AppendAsync(daemon, Entry(1));
        var (first, second) = (Entry(2), Entry(3));

        var waiting = await daemon.InScopeAsync<IServiceProvider, Task>(async services =>
        {
            await using var step = await services.GetRequiredService<SwitchBoardDbContext>().Database.BeginTransactionAsync();
            await services.GetRequiredService<IControlAuditRepository>().AppendAsync(first, CancellationToken.None);

            // The other program begins while this one holds the store. It waits on a thread of its own.
            var other = Task.Run(() => AppendAsync(command, second));
            await Task.Delay(TimeSpan.FromMilliseconds(600));
            Assert.False(other.IsCompleted, "The second append did not wait for the first.");

            // Nobody has read the first one's entry yet, and the second has written nothing.
            Assert.Equal(["1"], await ByHandAsync(daemon, "SELECT COUNT(*) FROM control_audit_entries"));

            await step.CommitAsync();
            return other;
        });
        await waiting.WaitAsync(TimeSpan.FromSeconds(60));

        var held = await HeldAsync(command);

        Assert.Equal([first.Id, second.Id], held.Skip(1).Select(entry => entry.Id));
        Assert.Equal(Intact(3), await WalkAsync(command));
        Assert.Equal(Chained(held), await LinksAsync(daemon));
    }

    // Two programs, each appending from several places at once, on connections of their own. Whatever order the
    // store lets them in, every entry is linked to the one that came to stand before it.
    [Fact]
    public async Task Two_programs_appending_at_once_leave_one_chain_without_a_gap()
    {
        const int Each = 12;
        await using var daemon = await TemporaryStore.CreateAsync();
        await using var command = await TemporaryStore.OpenAsync(daemon.DataDirectory);

        var writers = new[] { daemon, command, daemon, command }
            .Select((store, writer) => Task.Run(() => AppendAsync(store, Entries(1 + (writer * 100), Each))))
            .ToArray();
        await Task.WhenAll(writers).WaitAsync(TimeSpan.FromMinutes(3));

        var held = await HeldAsync(daemon);

        Assert.Equal(4 * Each, held.Count);
        Assert.Equal(Intact(4 * Each), await WalkAsync(command));
        Assert.Equal(Chained(held), await LinksAsync(command));
        Assert.Equal([$"1|{4 * Each}|{4 * Each}"], await ByHandAsync(daemon, "SELECT MIN(sequence), MAX(sequence), COUNT(*) FROM control_audit_entries"));
        Assert.Equal([$"{4 * Each}"], await ByHandAsync(daemon, End));
    }

    // What is linked is what the store keeps, so an entry matches its link when it is read back: an instant
    // finer than a millisecond, text in other scripts, and a text cut at its limit in the middle of a character,
    // which the store keeps as U+FFFD.
    [Fact]
    public async Task What_is_linked_is_what_the_store_hands_back()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var fine = Now.AddTicks(4_321);
        var cut = new string('x', ControlAuditConsts.MaxValueLength - 1) + "😀";
        var entry = ControlAuditEntry.Record(
            ControlAuditEntryId.New(fine),
            fine,
            Actor.ForAccessToken(new AccessTokenId(Guid.CreateVersion7(fine)), new string('名', ControlAuditConsts.MaxActorNameLength)).Value,
            new ControlAction(ControlActionKind.SelectProxy, "Ausgang “Süd” — 出口", cut).WithPreviousValue("tōkyō   ✈"),
            ControlOutcome.Rejected,
            "'" + cut + "' is not a member of proxy group 'Ausgang “Süd” — 出口'.");
        Assert.True(char.IsHighSurrogate(entry.RequestedValue![^1]));

        await AppendAsync(store, Entry(1), entry, Entry(3));

        var held = await HeldAsync(store);
        Assert.Equal(Now, held[1].OccurredAt);
        Assert.Equal('�', held[1].RequestedValue![^1]);
        Assert.Equal(Intact(3), await WalkAsync(store));
        Assert.Equal(Chained(held), await LinksAsync(store));
    }

    // ---- each kind of break, made around the model and named ------------------------------------------------------

    // SECURITY INVARIANT: an entry that was edited in the store, around every command, shows: whichever field
    // it was, the trail no longer verifies, and the entry is named as altered.
    [Fact]
    public Task An_entry_edited_with_raw_sql_is_named_as_altered_whichever_field_it_was() => EachIsFoundAtEntryEightAsync(
        [
            ("what was asked for edited", "requested_value = 'DIRECT'"),
            ("what was asked for made nothing", "requested_value = NULL"),
            ("what was asked for made empty", "requested_value = ''"),
            ("the value before edited", "previous_value = 'DIRECT'"),
            ("the outcome edited", "outcome = 1"),
            ("the reason taken away", "reason = NULL"),
            ("the reason made another", "reason = 'The engine''s controller could not be reached.'"),
            ("the instant moved a day", "occurred_at = occurred_at - 86400000"),
            ("the instant moved a millisecond", "occurred_at = occurred_at + 1"),
            ("who asked edited", "actor_name = 'someone else'"),
            ("how they proved it edited", "actor_kind = 3 - actor_kind"),
            ("the token taken away", "actor_token_id = NULL"),
            ("the token made another", "actor_token_id = '0192E000-0000-7000-8000-00000000ABCD'"),
            ("the action edited", "action = 5"),
            ("a space added to the target", "target = target || ' '"),
            ("the id made another", "id = '0192F0C1-A2B3-7C4D-8E5F-60718293A4B5'"),
            ("several fields edited at once", "outcome = 1, reason = NULL, requested_value = 'DIRECT'"),
        ],
        AuditBreakKind.Altered);

    [Fact]
    public async Task The_newest_entry_edited_is_altered_too()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 5));

        // The newest entry succeeded. Here it is made to say that it failed.
        Assert.Equal(["1"], await ByHandAsync(store, "UPDATE control_audit_entries SET outcome = 3, reason = 'The engine''s controller could not be reached.' WHERE sequence = 5 AND outcome = 1 RETURNING 1"));

        Assert.Equal(Broken(4, 5, AuditBreakKind.Altered), await WalkAsync(store));
    }

    // SECURITY INVARIANT: what is read back from the store is input. A column that holds something an entry
    // cannot have there does not stop the walk, and is not converted into a value it does not say: the entry
    // cannot be read as what was recorded, which is what altered means.
    [Fact]
    public Task An_entry_that_can_no_longer_be_read_is_altered_and_does_not_stop_the_walk() => EachIsFoundAtEntryEightAsync(
        [
            ("an instant that is a text", "occurred_at = 'not an instant'"),
            ("an instant that is a fraction", "occurred_at = 1791619200123.5"),
            ("an outcome that is a fraction", "outcome = 2.5"),
            ("an action that is bytes", "action = x'01'"),
            ("an actor kind that is a text", "actor_kind = 'AccessToken'"),
            ("a target that is bytes", "target = x'00ff'"),
            ("an id that is no identifier", "id = 'not an id'"),
            ("a token id that is a number", "actor_token_id = 12"),
            ("a requested value that is bytes", "requested_value = zeroblob(9)"),
            ("a reason longer than the trail ever records", "reason = replace(hex(zeroblob(513)), '00', 'x')"),
            ("a target a megabyte long", "target = hex(zeroblob(524288))"),
        ],
        AuditBreakKind.Altered);

    // SECURITY INVARIANT: an entry that was deleted shows, wherever it stood. In the middle and at the beginning
    // a number is missing between two that are there. At the end no entry follows, and what shows it is the
    // last number given, which is kept in a row of its own, apart from the entries.
    [Fact]
    public async Task An_entry_deleted_with_raw_sql_is_named_as_removed_at_the_first_missing_number()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        await ByHandAsync(store, "CREATE TABLE as_recorded AS SELECT * FROM control_audit_entries");

        foreach (var (deleted, checkedBefore, missing) in new[]
        {
            ("sequence = 6", 5L, 6L),
            ("sequence BETWEEN 4 AND 9", 3, 4),
            ("sequence IN (3, 7, 11)", 2, 3),
            ("sequence = 1", 0, 1),
            ("sequence <= 3", 0, 1),
            ("sequence = 12", 11, 12),
            ("sequence >= 10", 9, 10),
            ("1 = 1", 0, 1),
        })
        {
            await ByHandAsync(store, $"DELETE FROM control_audit_entries WHERE {deleted}");

            var found = await WalkAsync(store);
            Assert.True(Broken(checkedBefore, missing, AuditBreakKind.Removed) == found, $"With the entries deleted where {deleted}: {found}.");

            // Put back as they were recorded, each under its own number, and the trail verifies again.
            await ByHandAsync(store, $"INSERT INTO control_audit_entries (sequence, {Columns}) SELECT sequence, {Columns} FROM as_recorded WHERE sequence NOT IN (SELECT sequence FROM control_audit_entries)");
            Assert.True(Intact(12) == await WalkAsync(store), $"After the entries deleted where {deleted} were put back.");
        }
    }

    // SECURITY INVARIANT: two entries put in each other's place show. Each still carries the link that was made
    // for it, so neither alone is wrong; neither follows from the entry that now stands before it.
    [Fact]
    public async Task Two_entries_swapped_with_raw_sql_are_named_as_reordered_or_replaced_at_the_first_of_them()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        var recorded = await HeldAsync(store);

        foreach (var (first, second) in new[] { (5L, 6L), (3, 9), (1, 12), (11, 12), (1, 2) })
        {
            await SwapAsync(store, first, second);

            // The two stand in each other's place, nothing else moved, and the store's numbering is as it was.
            var held = await HeldAsync(store);
            Assert.Equal((recorded[(int)second - 1].Id, recorded[(int)first - 1].Id), (held[(int)first - 1].Id, held[(int)second - 1].Id));
            Assert.Equal(["12|12|12"], await ByHandAsync(store, "SELECT MAX(sequence), COUNT(*), (SELECT sequence FROM control_audit_chain_end) FROM control_audit_entries"));

            var found = await WalkAsync(store);
            Assert.True(Broken(first - 1, first, AuditBreakKind.ReorderedOrReplaced) == found, $"With entries {first} and {second} in each other's place: {found}.");

            // Swapped back, each is where it was recorded.
            await SwapAsync(store, first, second);
            Assert.True(Intact(12) == await WalkAsync(store), $"After entries {first} and {second} were put back.");
        }
    }

    // Only what two entries say exchanged, each keeping its link. Neighbours are then two entries in another
    // order. Two entries that are apart are each an entry whose content does not match its link, and the first
    // of them is what is named: the entry after it still follows from the link it carries.
    [Fact]
    public async Task What_two_entries_say_exchanged_shows_as_reordered_for_neighbours_and_as_altered_otherwise()
    {
        const string Said = "occurred_at, actor_kind, actor_token_id, actor_name, action, target, previous_value, requested_value, outcome, reason, request_id, operation_id, encoding_version";
        static string Exchange(int first, int second) =>
            $"""
            BEGIN IMMEDIATE;
            CREATE TEMP TABLE said AS SELECT sequence, {Said} FROM control_audit_entries WHERE sequence IN ({first}, {second});
            UPDATE control_audit_entries SET ({Said}) = (SELECT {Said} FROM said WHERE said.sequence = {first} + {second} - control_audit_entries.sequence) WHERE sequence IN ({first}, {second});
            DROP TABLE said;
            COMMIT;
            """;

        await using var neighbours = await TemporaryStore.CreateAsync();
        await AppendAsync(neighbours, Entries(1, 12));
        await ByHandAsync(neighbours, Exchange(5, 6));
        Assert.Equal(Broken(4, 5, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(neighbours));

        await using var apart = await TemporaryStore.CreateAsync();
        await AppendAsync(apart, Entries(1, 12));
        await ByHandAsync(apart, Exchange(3, 9));
        Assert.Equal(Broken(2, 3, AuditBreakKind.Altered), await WalkAsync(apart));
    }

    // An entry whose link is not the chain's: it was put there, or its link was written, by something that did
    // not make the chain. These are links the table takes, each being thirty-two bytes.
    [Fact]
    public Task An_entry_whose_link_is_not_the_chains_is_named_as_reordered_or_replaced() => EachIsFoundAtEntryEightAsync(
        [
            ("a link of someone's own making", "link = randomblob(32)"),
            ("the link of another entry", "link = (SELECT link FROM control_audit_entries WHERE sequence = 3)"),
            ("the link before the first entry", "link = zeroblob(32)"),
            ("a link of someone's own making and other content", "link = randomblob(32), requested_value = 'DIRECT'"),
        ],
        AuditBreakKind.ReorderedOrReplaced);

    // SECURITY INVARIANT: what is read back from the store is input, the link too. The table refuses what is no
    // link. Whoever can write the file can switch that check off, and what is written there then is read as no
    // link at all, which is a break at that entry: it neither stops the walk nor is it taken for a link.
    [Fact]
    public Task What_is_no_link_is_refused_by_the_table_and_written_around_it_is_a_break() => EachIsFoundAtEntryEightAsync(
        [
            ("a link that is a text", "link = 'a link'"),
            ("a link that is a number", "link = 8"),
            ("a link that is too short", "link = randomblob(31)"),
            ("a link that is too long", "link = randomblob(33)"),
            ("a link that is empty", "link = x''"),
            ("a link that is a text, and other content", "link = 'a link', requested_value = 'DIRECT'"),
        ],
        AuditBreakKind.ReorderedOrReplaced,
        aroundTheChecks: true);

    // SECURITY INVARIANT: every row the trail holds is handed to the walk, and the entry's number is read as
    // input like the rest of it. The table refuses what is no number an entry can bear. Written past that
    // check, such a row is at no place of the chain: the walk ends where it meets it, or at the number it
    // left missing, whichever comes first. It is never passed over, and it does not stop the walk.
    [Fact]
    public async Task What_is_no_number_is_refused_by_the_table_and_a_row_that_bears_none_is_never_passed_over()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        var eighth = (await ByHandAsync(store, "SELECT id FROM control_audit_entries WHERE sequence = 8")).Single();

        foreach (var (number, found) in new[]
        {
            // A text or bytes are sorted after every number: the walk meets the number that is missing first.
            ("'eight'", Broken(7, 8, AuditBreakKind.Removed)),
            ("x'08'", Broken(7, 8, AuditBreakKind.Removed)),

            // A fraction is sorted where it lies: the walk meets the row where the eighth entry was.
            ("7.5", Broken(7, 8, AuditBreakKind.ReorderedOrReplaced)),

            // Nought and what is below it are sorted before every number: the walk meets the row first of all.
            ("0", Broken(0, 1, AuditBreakKind.ReorderedOrReplaced)),
            ("-3", Broken(0, 1, AuditBreakKind.ReorderedOrReplaced)),
        })
        {
            var change = $"UPDATE control_audit_entries SET sequence = {number} WHERE id = '{eighth}'";
            Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, change))).SqliteErrorCode);
            await store.WriteAroundTheChecksAsync(change);

            var walked = await WalkAsync(store);
            Assert.True(found == walked, $"With {number} as the eighth entry's number: {walked}.");

            // The trail is still read and still measured, and nothing of it goes for that.
            Assert.Equal(12, (await HeldAsync(store)).Count);
            Assert.Equal((12L, 0L), ((await ExtentAsync(store)).Recorded, (await ExtentAsync(store)).Dropped));
            Assert.Equal(0, (await TrimAsync(store, Now)).Value);

            await ByHandAsync(store, $"UPDATE control_audit_entries SET sequence = 8 WHERE id = '{eighth}'");
            Assert.True(Intact(12) == await WalkAsync(store), $"After the eighth entry's number was put back from {number}.");
        }

        // A number that is in use is refused as well, and so is an entry with no number at all.
        foreach (var refused in new[] { "UPDATE control_audit_entries SET sequence = 7 WHERE sequence = 8", "UPDATE control_audit_entries SET sequence = NULL WHERE sequence = 8" })
        {
            Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, refused))).SqliteErrorCode);
        }

        // A thirteenth row, put in beside the twelve with a text where its number belongs. The trail's own
        // reading returns it, so a walk that passed it over would vouch for a trail it had not seen.
        await store.WriteAroundTheChecksAsync(
            "INSERT INTO control_audit_entries (sequence, occurred_at, actor_kind, actor_name, action, target, requested_value, outcome, id, link) "
            + "VALUES ('no number', 1791619200123, 2, 'operator', 1, 'Exit', 'seattle', 1, '0192F0C1-A2B3-7C4D-8E5F-60718293A4B5', randomblob(32))");
        Assert.Contains(await HeldAsync(store), entry => entry.Id.Value == Guid.Parse("0192F0C1-A2B3-7C4D-8E5F-60718293A4B5"));
        Assert.Equal(Broken(12, 13, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));

        // And it does not stop an entry from being recorded, or take a number: the next entry is the thirteenth.
        await AppendAsync(store, Entry(13));
        Assert.Equal(["13"], await ByHandAsync(store, End));
        Assert.Equal(Broken(13, 14, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));
    }

    // Whoever can write the file can also put a table in the place of the trail's that has none of its rules:
    // no check, no column that must hold something, no number that is in use. What stands in it is read as
    // input all the same: an entry with nothing where its link belongs, or its number, and a number borne
    // twice, are each a break and stop nothing.
    [Fact]
    public async Task In_a_table_put_in_the_trails_place_that_refuses_nothing_an_entry_is_still_read_as_input()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, "UPDATE control_audit_entries SET link = NULL WHERE sequence = 8"))).SqliteErrorCode);

        await ByHandAsync(
            store,
            """
            BEGIN IMMEDIATE;
            ALTER TABLE control_audit_entries RENAME TO control_audit_entries_as_made;
            CREATE TABLE control_audit_entries AS SELECT * FROM control_audit_entries_as_made;
            COMMIT;
            """);
        Assert.Equal(Intact(12), await WalkAsync(store));

        foreach (var (what, change, found) in new[]
        {
            ("no link", "UPDATE control_audit_entries SET link = NULL WHERE sequence = 8", Broken(7, 8, AuditBreakKind.ReorderedOrReplaced)),
            ("no link on the newest entry", "UPDATE control_audit_entries SET link = NULL WHERE sequence = 12", Broken(11, 12, AuditBreakKind.ReorderedOrReplaced)),
            ("no number", "UPDATE control_audit_entries SET sequence = NULL WHERE sequence = 8", Broken(0, 1, AuditBreakKind.ReorderedOrReplaced)),
            ("a number borne twice", "INSERT INTO control_audit_entries SELECT * FROM control_audit_entries WHERE sequence = 5", Broken(5, 5, AuditBreakKind.ReorderedOrReplaced)),
        })
        {
            await ByHandAsync(store, change);

            var walked = await WalkAsync(store);
            Assert.True(found == walked, $"With {what}: {walked}.");

            await ByHandAsync(store, "BEGIN IMMEDIATE; DELETE FROM control_audit_entries; INSERT INTO control_audit_entries SELECT * FROM control_audit_entries_as_made; COMMIT;");
            Assert.True(Intact(12) == await WalkAsync(store), $"After {what} was put back as it was recorded.");
        }

        // An entry is recorded in it as in the trail's own table, and follows from the newest. Where the newest
        // carries nothing, it follows from the origin, and the entry that carries nothing is where a walk ends.
        await ByHandAsync(store, "UPDATE control_audit_entries SET link = NULL WHERE sequence = 12");
        await AppendAsync(store, Entry(13));
        Assert.Equal($"13:{AuditLink.Origin.Then(13, (await HeldAsync(store))[^1].Content)}", (await LinksAsync(store)).Split(' ')[^1]);
        Assert.Equal(Broken(11, 12, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));
    }

    // An entry written around the commands, by anyone with a SQL prompt. The table takes none without a
    // number and a link, and none with a number that is in use. One put in after the newest, with a link of
    // its writer's own making, is a break, and stays one: nothing links it later, and its number is not given
    // again, though the row that keeps the last number given does not know of it.
    [Fact]
    public async Task An_entry_put_in_around_the_commands_is_a_break_and_its_number_is_not_given_again()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 4));
        static string PutIn(string columns, string values) =>
            $"INSERT INTO control_audit_entries (occurred_at, actor_kind, actor_name, action, target, requested_value, outcome, id{columns}) VALUES (1791619200123, 2, 'operator', 1, 'Exit', 'seattle', 1, '0192F0C1-A2B3-7C4D-8E5F-60718293A4B5'{values})";

        foreach (var refused in new[]
        {
            PutIn(string.Empty, string.Empty),
            PutIn(", sequence", ", 5"),
            PutIn(", link", ", randomblob(32)"),
            PutIn(", sequence, link", ", 4, randomblob(32)"),
            PutIn(", sequence, link", ", 5, NULL"),
        })
        {
            Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, refused))).SqliteErrorCode);
        }

        await ByHandAsync(store, PutIn(", sequence, link", ", 5, randomblob(32)"));
        var links = await LinksAsync(store);
        Assert.Equal(Broken(4, 5, AuditBreakKind.Altered), await WalkAsync(store));
        Assert.Equal(["4"], await ByHandAsync(store, End));

        // The store is brought up to date again, by this program and by the command, and an entry is appended
        // after it. The entry that was put in is as it was, and the next entry is the sixth, not a second fifth.
        Assert.Empty(await store.MigrateAsync());
        using var said = new StringWriter();
        Assert.Equal(0, await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "platform", "access", "token", "list"], said, said));
        await AppendAsync(store, Entry(6));

        Assert.Equal(["1,2,3,4,5,6"], await ByHandAsync(store, Sequences));
        Assert.Equal(["6"], await ByHandAsync(store, End));
        Assert.StartsWith(links, await LinksAsync(store), StringComparison.Ordinal);
        Assert.Equal(Broken(4, 5, AuditBreakKind.Altered), await WalkAsync(store));
    }

    // ---- trimming, and the chain of what is left ------------------------------------------------------------------

    // SECURITY INVARIANT: trimming leaves the chain checkable. The link of the last entry dropped is kept, in
    // the one row that says where the chain of what is left starts, and a walk starts from it: the oldest
    // entry held is checked against what stood before it like any other.
    [Fact]
    public async Task After_a_trim_the_trail_is_verified_from_the_link_of_the_last_entry_dropped()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var windowStart = Kept.WindowStartsAt(Now);
        await AppendAsync(store, Entries(1, 6, windowStart.AddDays(-1)));
        await AppendAsync(store, Entries(7, 4, Now));
        var links = (await LinksAsync(store)).Split(' ');
        Assert.Equal(Intact(10), await WalkAsync(store));

        // Nothing was dropped yet, and the store says nothing of where the chain of what it keeps starts.
        Assert.Empty(await ByHandAsync(store, Start));

        Assert.Equal(6, (await TrimAsync(store, Now)).Value);

        Assert.Equal([links[5]], await ByHandAsync(store, Start));
        Assert.Equal(Intact(4), await WalkAsync(store));
        Assert.Equal(string.Join(' ', links[6..]), await LinksAsync(store));
        Assert.Equal(new AuditTrailExtent(Recorded: 10, Dropped: 6, OldestKeptAt: Now), await ExtentAsync(store));

        // What is recorded next is linked to the newest entry held, as before.
        await AppendAsync(store, Entry(11, Now));
        Assert.Equal(Intact(5), await WalkAsync(store));

        // A trim that finds nothing to drop leaves the row as it is, and writes nothing.
        Assert.Equal(0, (await TrimAsync(store, Now)).Value);
        Assert.Equal([links[5]], await ByHandAsync(store, Start));

        // The oldest entry held is checked against that link: edited, it is the first break.
        await ByHandAsync(store, "UPDATE control_audit_entries SET requested_value = 'DIRECT' WHERE sequence = 7");
        Assert.Equal(Broken(0, 7, AuditBreakKind.Altered), await WalkAsync(store));
    }

    [Fact]
    public async Task A_trail_that_dropped_everything_still_says_what_the_next_entry_is_linked_to()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 5, Now));
        var newest = (await LinksAsync(store)).Split(' ')[^1];

        Assert.Equal(5, (await TrimAsync(store, Now.AddYears(1))).Value);

        Assert.Equal([newest], await ByHandAsync(store, Start));
        Assert.Equal(Intact(0), await WalkAsync(store));

        // After a restart: the next entry is the sixth, and follows from the fifth, which is gone.
        await using var restarted = await TemporaryStore.OpenAsync(store.DataDirectory);
        await AppendAsync(restarted, Entry(6, Now.AddYears(1)), Entry(7, Now.AddYears(1)));

        var held = await HeldAsync(restarted);
        Assert.Equal(Intact(2), await WalkAsync(restarted));
        Assert.Equal(Chained(held, after: 5, from: AuditLink.Create(Convert.FromHexString(newest.Split(':')[1])).Value), await LinksAsync(restarted));
        Assert.Equal(new AuditTrailExtent(Recorded: 7, Dropped: 5, OldestKeptAt: Now.AddYears(1)), await ExtentAsync(restarted));
    }

    // The link is kept in the same step as the entries go: both happen, or neither. A trim inside a step that is
    // taken back has dropped nothing, and the row says what it said.
    [Fact]
    public async Task A_trim_that_is_taken_back_leaves_the_start_of_the_chain_where_it_was()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 3, Kept.WindowStartsAt(Now).AddDays(-1)));
        await AppendAsync(store, Entries(4, 2, Now));

        var trimmed = await store.InScopeAsync<IServiceProvider, Result<long, Error>>(async services =>
        {
            await using var step = await services.GetRequiredService<SwitchBoardDbContext>().Database.BeginTransactionAsync();
            var dropped = await services.GetRequiredService<IControlAuditRepository>().TrimAsync(Kept, Now, CancellationToken.None);

            // Inside the step the row has moved with the entries.
            Assert.Equal([3L], await services.GetRequiredService<SwitchBoardDbContext>().Database.SqlQueryRaw<long>("SELECT sequence AS Value FROM control_audit_chain_start").ToListAsync());
            await step.RollbackAsync();
            return dropped;
        });

        Assert.Equal(3, trimmed.Value);
        Assert.Empty(await ByHandAsync(store, Start));
        Assert.Equal(Intact(5), await WalkAsync(store));
    }

    // What a trim drops, it drops with what was wrong with it: the trail that is left is verified from where it
    // now starts. A break among the oldest entries is evidence while they are kept, and goes with them.
    [Fact]
    public async Task A_break_among_the_entries_a_trim_drops_goes_with_them()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 4, Kept.WindowStartsAt(Now).AddDays(-1)));
        await AppendAsync(store, Entries(5, 3, Now));
        await ByHandAsync(store, "UPDATE control_audit_entries SET target = 'somewhere else' WHERE sequence = 2");
        Assert.Equal(Broken(1, 2, AuditBreakKind.Altered), await WalkAsync(store));

        Assert.Equal(4, (await TrimAsync(store, Now)).Value);

        Assert.Equal(Intact(3), await WalkAsync(store));
    }

    // An entry whose link is no link passes the origin on, to the entry recorded after it and to the row a trim
    // keeps. So the chain is taken up again after it, the entry itself is where a walk ends while it is held,
    // and once it has been dropped what is left verifies from where it starts. The table takes no such entry:
    // this one was written by someone who switched its checks off.
    [Fact]
    public async Task The_chain_is_taken_up_again_after_an_entry_whose_link_is_no_link()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 3, Kept.WindowStartsAt(Now).AddDays(-1)));
        await store.WriteAroundTheChecksAsync("UPDATE control_audit_entries SET link = 'none' WHERE sequence = 3");
        await AppendAsync(store, Entries(4, 2, Now));
        Assert.Equal(Broken(2, 3, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));

        Assert.Equal(3, (await TrimAsync(store, Now)).Value);

        Assert.Equal([$"3:{AuditLink.Origin}"], await ByHandAsync(store, Start));
        Assert.Equal(Intact(2), await WalkAsync(store));
        Assert.Equal(Chained(await HeldAsync(store), after: 3), await LinksAsync(store));
    }

    // The row that says where the chain starts is the store's, and whoever can write the store can write it. A
    // link there that is not the one the oldest entry was chained from shows as a break at that entry. The
    // table itself refuses what is no link, no number an entry could have borne, and a second row.
    [Fact]
    public async Task The_start_of_the_chain_is_read_as_input_and_the_table_refuses_what_cannot_be_one()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 3, Kept.WindowStartsAt(Now).AddDays(-1)));
        await AppendAsync(store, Entries(4, 3, Now));
        Assert.Equal(3, (await TrimAsync(store, Now)).Value);
        var start = (await ByHandAsync(store, "SELECT quote(link) FROM control_audit_chain_start")).Single();

        foreach (var refused in new[]
        {
            "UPDATE control_audit_chain_start SET link = 'a link'",
            "UPDATE control_audit_chain_start SET link = randomblob(31)",
            "UPDATE control_audit_chain_start SET link = NULL",
            "UPDATE control_audit_chain_start SET sequence = 0",
            "UPDATE control_audit_chain_start SET sequence = -1",
            "UPDATE control_audit_chain_start SET sequence = 'three'",
            "UPDATE control_audit_chain_start SET sequence = 2.5",
            "UPDATE control_audit_chain_start SET sequence = NULL",
            "INSERT INTO control_audit_chain_start (id, sequence, link) VALUES (2, 3, zeroblob(32))",
        })
        {
            var thrown = await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, refused));
            Assert.Equal(RefusedByTheTable, thrown.SqliteErrorCode);
        }

        Assert.Equal(Intact(3), await WalkAsync(store));

        // Another link: the oldest entry held does not follow from it.
        await ByHandAsync(store, "UPDATE control_audit_chain_start SET link = randomblob(32)");
        Assert.Equal(Broken(0, 4, AuditBreakKind.Altered), await WalkAsync(store));

        // Another number: entries are then missing after it, or stand where it says everything was dropped.
        await ByHandAsync(store, $"UPDATE control_audit_chain_start SET link = {start}, sequence = 1");
        Assert.Equal(Broken(0, 2, AuditBreakKind.Removed), await WalkAsync(store));
        await ByHandAsync(store, "UPDATE control_audit_chain_start SET sequence = 5");
        Assert.Equal(Broken(0, 4, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));

        // Written past the table's checks, what is no link is read as the origin, and what is no number as
        // nothing dropped: neither is what the oldest entry held follows from.
        await ByHandAsync(store, "UPDATE control_audit_chain_start SET sequence = 3");
        await store.WriteAroundTheChecksAsync("UPDATE control_audit_chain_start SET link = 'a link'");
        Assert.Equal(Broken(0, 4, AuditBreakKind.Altered), await WalkAsync(store));
        await store.WriteAroundTheChecksAsync($"UPDATE control_audit_chain_start SET link = {start}, sequence = 'three'");
        Assert.Equal(Broken(0, 1, AuditBreakKind.Removed), await WalkAsync(store));

        // The row gone. A store that does not say that it dropped an entry has dropped none: the walk starts
        // before the first entry of all, and the three that went are found missing.
        await ByHandAsync(store, "DELETE FROM control_audit_chain_start");
        Assert.Equal(Broken(0, 1, AuditBreakKind.Removed), await WalkAsync(store));

        // Bringing the store up to date makes no row and links nothing: it is as it was found.
        var links = await LinksAsync(store);
        Assert.Empty(await store.MigrateAsync());
        Assert.Empty(await ByHandAsync(store, Start));
        Assert.Equal(links, await LinksAsync(store));
        Assert.Equal(Broken(0, 1, AuditBreakKind.Removed), await WalkAsync(store));

        // The next trim that drops entries writes the row again, with the last of them, and what is recorded
        // after it is verified from there. Until then the break is evidence, and it goes with the entries it
        // was found at.
        Assert.Equal(3, (await TrimAsync(store, Now.AddYears(1))).Value);
        Assert.Equal([links.Split(' ')[^1]], await ByHandAsync(store, Start));
        await AppendAsync(store, Entry(7, Now.AddYears(1)));
        Assert.Equal(Intact(1), await WalkAsync(store));
    }

    // ---- a store is made with the chain in it -----------------------------------------------------------------------

    // SECURITY INVARIANT: there is no entry without a link, and no store without the chain. One migration makes
    // the tables, with the link required and held to thirty-two bytes, and the first entry of all is linked to
    // the origin as it is appended. Nothing links an entry afterwards.
    [Fact]
    public async Task A_store_is_made_with_the_chain_in_it_and_its_first_entry_is_linked_as_it_is_appended()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var applied = await store.MigrateAsync();

        Assert.Equal(4, applied.Count);
        Assert.EndsWith("_CreateAccessTokensAndAuditTrail", applied[0], StringComparison.Ordinal);
        Assert.EndsWith("_AddOperationAuditCorrelation", applied[1], StringComparison.Ordinal);
        Assert.Equal(applied.Take(2), await ByHandAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId"));
        var table = (await ByHandAsync(store, "SELECT sql FROM sqlite_master WHERE name = 'control_audit_entries'")).Single();
        Assert.Contains("\"link\" BLOB NOT NULL,", table, StringComparison.Ordinal);
        Assert.Contains("CONSTRAINT \"CK_control_audit_entries_link_is_a_link\" CHECK (typeof(link) = 'blob' AND length(link) = 32)", table, StringComparison.Ordinal);

        // It holds nothing yet, neither end of the chain has moved, and it verifies.
        Assert.Empty(await ByHandAsync(store, Start));
        Assert.Empty(await ByHandAsync(store, End));
        Assert.Equal(Intact(0), await WalkAsync(store));

        // The table takes no entry without a link, or with something there that is none, whoever writes it.
        static string PutIn(string column, string value) =>
            $"INSERT INTO control_audit_entries (sequence, occurred_at, actor_kind, actor_name, action, target, requested_value, outcome, id{column}) VALUES (1, 1791619200123, 2, 'operator', 1, 'Exit', 'seattle', 1, '0192F0C1-A2B3-7C4D-8E5F-60718293A4B5'{value})";
        foreach (var refused in new[] { PutIn(string.Empty, string.Empty), PutIn(", link", ", NULL"), PutIn(", link", ", 'a link'"), PutIn(", link", ", randomblob(31)"), PutIn(", link", ", zeroblob(33)") })
        {
            Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, refused))).SqliteErrorCode);
        }

        Assert.Empty(await ByHandAsync(store, "SELECT 1 FROM control_audit_entries"));

        // The first entry of all is linked as it is appended, to the origin, and so is every one after it.
        await AppendAsync(store, Entries(1, 3));

        var held = await HeldAsync(store);
        Assert.Equal($"1:{AuditLink.Origin.Then(1, held[0].Content)}", (await LinksAsync(store)).Split(' ')[0]);
        Assert.Equal(Chained(held), await LinksAsync(store));
        Assert.Equal(Intact(3), await WalkAsync(store));
    }

    // Bringing the store up to date makes tables and does nothing else. It reads nothing of the trail and
    // writes nothing of it: an entry whose link is not the chain's is as it was afterwards, and so are the
    // two ends of the chain, whichever program brought the store up to date and however often.
    [Fact]
    public async Task Bringing_the_store_up_to_date_reads_and_writes_nothing_of_the_trail()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 6));
        await store.WriteAroundTheChecksAsync("UPDATE control_audit_entries SET link = 'none' WHERE sequence = 4");
        await ByHandAsync(store, "DELETE FROM control_audit_chain_end");
        var (links, found) = (await LinksAsync(store), await WalkAsync(store));
        Assert.Equal(Broken(3, 4, AuditBreakKind.ReorderedOrReplaced), found);

        var (applied, statements) = await WatchedAsync<DatabaseMigrator, IReadOnlyList<string>>(store, migrator => migrator.MigrateAsync(CancellationToken.None));
        using var said = new StringWriter();
        var byTheCommand = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "platform", "access", "token", "list"], said, said);

        Assert.Empty(applied);
        Assert.Equal(0, byTheCommand);
        Assert.NotEmpty(statements);
        Assert.DoesNotContain(statements, statement => statement.Contains("control_audit", StringComparison.Ordinal));
        Assert.Equal(links, await LinksAsync(store));
        Assert.Empty(await ByHandAsync(store, Start));
        Assert.Empty(await ByHandAsync(store, End));
        Assert.Equal(found, await WalkAsync(store));
    }

    // ---- the number an entry is given -------------------------------------------------------------------------------

    // SECURITY INVARIANT: no number is given twice. The newest entries taken out around the commands leave
    // their numbers missing, which is how it shows; what is recorded next takes the number after the last one
    // given, and not one of theirs, so it goes on showing.
    [Fact]
    public async Task After_the_newest_entries_were_taken_out_their_numbers_are_not_given_again()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 12));
        await ByHandAsync(store, "DELETE FROM control_audit_entries WHERE sequence >= 10");
        Assert.Equal(Broken(9, 10, AuditBreakKind.Removed), await WalkAsync(store));

        // By a program that was started since, which knows nothing but what the store holds.
        await using var restarted = await TemporaryStore.OpenAsync(store.DataDirectory);
        await AppendAsync(restarted, Entry(13));

        Assert.Equal(["1,2,3,4,5,6,7,8,9,13"], await ByHandAsync(store, Sequences));
        Assert.Equal(["13"], await ByHandAsync(store, End));
        Assert.Equal(Broken(9, 10, AuditBreakKind.Removed), await WalkAsync(restarted));
        Assert.Equal(new AuditTrailExtent(Recorded: 13, Dropped: 0, OldestKeptAt: Now.AddSeconds(1)), await ExtentAsync(restarted));
    }

    // SECURITY INVARIANT: the row that keeps the last number given is input, like everything else in the
    // store. The table refuses what no entry could have been given. Lowered, removed, or written past the
    // table's checks, it neither stops an entry from being recorded nor has a number given again: the next
    // number is one more than the greatest the store shows anywhere, and the row is put right with it.
    [Fact]
    public async Task The_row_that_keeps_the_last_number_given_is_read_as_input_and_no_number_is_given_twice()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 5));
        Assert.Equal(["5"], await ByHandAsync(store, End));

        foreach (var refused in new[]
        {
            "UPDATE control_audit_chain_end SET sequence = 0",
            "UPDATE control_audit_chain_end SET sequence = -1",
            "UPDATE control_audit_chain_end SET sequence = 'many'",
            "UPDATE control_audit_chain_end SET sequence = 2.5",
            "UPDATE control_audit_chain_end SET sequence = NULL",
            "INSERT INTO control_audit_chain_end (id, sequence) VALUES (2, 5)",
        })
        {
            Assert.Equal(RefusedByTheTable, (await Assert.ThrowsAsync<SqliteException>(() => ByHandAsync(store, refused))).SqliteErrorCode);
        }

        // Lowered: the entries the trail holds say more.
        await ByHandAsync(store, "UPDATE control_audit_chain_end SET sequence = 2");
        await AppendAsync(store, Entry(6));
        Assert.Equal(["6"], await ByHandAsync(store, End));

        // Gone: it is written again by the step that appends.
        await ByHandAsync(store, "DELETE FROM control_audit_chain_end");
        await AppendAsync(store, Entry(7));
        Assert.Equal(["7"], await ByHandAsync(store, End));

        // No number at all, written past the table's check.
        await store.WriteAroundTheChecksAsync("UPDATE control_audit_chain_end SET sequence = 'many'");
        await AppendAsync(store, Entry(8));
        Assert.Equal(["8"], await ByHandAsync(store, End));

        // The largest number the store can hold, which the table takes and which nothing could follow.
        await ByHandAsync(store, "UPDATE control_audit_chain_end SET sequence = 9223372036854775807");
        await AppendAsync(store, Entry(9));
        Assert.Equal(["9"], await ByHandAsync(store, End));

        Assert.Equal(["1,2,3,4,5,6,7,8,9"], await ByHandAsync(store, Sequences));
        Assert.Equal(Chained(await HeldAsync(store)), await LinksAsync(store));
        Assert.Equal(Intact(9), await WalkAsync(store));

        // An entry that bears that number bears none the trail could have given: it is a break where the walk
        // meets it, after the eighth, and what is recorded next is the tenth.
        await ByHandAsync(store, "UPDATE control_audit_entries SET sequence = 9223372036854775807 WHERE sequence = 9");
        Assert.Equal(Broken(8, 9, AuditBreakKind.ReorderedOrReplaced), await WalkAsync(store));
        await AppendAsync(store, Entry(10));
        Assert.Equal(["1,2,3,4,5,6,7,8,10,9223372036854775807"], await ByHandAsync(store, Sequences));
        Assert.Equal(["10"], await ByHandAsync(store, End));

        // Raised: the row then says that more numbers were given than the trail shows. That is what the newest
        // entries being taken out looks like, and it is found as that; the next number is the one after it.
        await ByHandAsync(store, "DELETE FROM control_audit_entries WHERE sequence > 8");
        await ByHandAsync(store, "UPDATE control_audit_chain_end SET sequence = 20");
        Assert.Equal(Broken(8, 9, AuditBreakKind.Removed), await WalkAsync(store));
        await AppendAsync(store, Entry(21));
        Assert.Equal(["1,2,3,4,5,6,7,8,21"], await ByHandAsync(store, Sequences));
        Assert.Equal(["21"], await ByHandAsync(store, End));
    }

    // The two ends of the chain stand in for each other where one of them is lost. With the trail trimmed
    // empty and the row of its newer end gone, the older end still says the number of the last entry dropped:
    // the trail still says how many it dropped, and no number up to that one is given again.
    [Fact]
    public async Task With_the_trail_trimmed_empty_the_numbering_goes_on_though_the_row_of_the_last_number_is_gone()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 5, Now));
        Assert.Equal(5, (await TrimAsync(store, Now.AddYears(1))).Value);
        await ByHandAsync(store, "DELETE FROM control_audit_chain_end");

        Assert.Equal(new AuditTrailExtent(Recorded: 5, Dropped: 5, OldestKeptAt: null), await ExtentAsync(store));
        Assert.Equal(Intact(0), await WalkAsync(store));

        await using var restarted = await TemporaryStore.OpenAsync(store.DataDirectory);
        await AppendAsync(restarted, Entry(6, Now.AddYears(1)));

        Assert.Equal(["6"], await ByHandAsync(store, Sequences));
        Assert.Equal(["6"], await ByHandAsync(store, End));
        Assert.Equal(Intact(1), await WalkAsync(restarted));
        Assert.Equal(new AuditTrailExtent(Recorded: 6, Dropped: 5, OldestKeptAt: Now.AddYears(1)), await ExtentAsync(restarted));
    }

    // ---- verifying, as a use case ---------------------------------------------------------------------------------

    /// <summary>Every line the composition logs, whoever wrote it.</summary>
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

    /// <summary>The modules composed as the daemon composes them, on a store of their own, with a log that can be read.</summary>
    private static (IHost Host, Log Log, string DatabasePath, string Parent) Composed()
    {
        var parent = Directory.CreateTempSubdirectory("switchboard-integration-tests-").FullName;
        var log = new Log();
        var engine = new StubEngine();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(log);
        builder.Logging.SetMinimumLevel(LogLevel.Information);
        builder.Logging.AddFilter("Microsoft.EntityFrameworkCore", LogLevel.Warning);
        builder.Services.AddSwitchBoard();
        builder.Services.Configure<StorageOptions>(options => options.DataDirectory = Path.Combine(parent, "data"));
        builder.Services.AddSingleton<IProxyGroupRepository>(engine);
        builder.Services.AddSingleton<IEngineGateway>(engine);
        return (builder.Build(), log, Path.Combine(parent, "data", SwitchBoardStorage.DatabaseFileName), parent);
    }

    private static async Task<TResult> InScopeAsync<TService, TResult>(IHost host, Func<TService, Task<TResult>> work)
        where TService : notnull
    {
        await using var scope = host.Services.CreateAsyncScope();
        return await work(scope.ServiceProvider.GetRequiredService<TService>());
    }

    /// <summary>
    /// One step of the store's upkeep, as the daemon runs it when it starts: the trimmer is run until it has
    /// verified, and stopped. Answers what the platform's own handlers and its trimmer said meanwhile. What
    /// another owner says of an event, which is written from a queue a moment after its command, is not theirs.
    /// </summary>
    private static async Task<IReadOnlyList<(string Category, LogLevel Level, string Text)>> SaidByOneStepOfUpkeepAsync(IHost host, Log log)
    {
        var record = host.Services.GetRequiredService<IAuditIntegrityRecord>();
        var (before, lines) = (record.Last, log.Lines.Count);
        using var stopping = new CancellationTokenSource();
        var running = host.Services.GetRequiredService<IStoreTrimmer>().RunAsync(stopping.Token);
        for (var waited = 0; ReferenceEquals(record.Last, before) && waited < 20_000; waited += 20)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(20));
        }

        // A moment more, for a line that should not come.
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        Assert.NotSame(before, record.Last);
        Assert.False(running.IsCompleted, "The upkeep ended by itself.");
        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
        return [.. log.Lines.Skip(lines).Where(line => line.Category.StartsWith("SwitchBoard.Platform.Application.", StringComparison.Ordinal))];
    }

    // The two use cases through the started bus and the generated pipeline. Verifying now answers and keeps
    // nothing; the upkeep's verification is what the trail then answers with.
    [Fact]
    public async Task Through_the_bus_verifying_now_answers_and_the_upkeeps_verification_is_what_the_trail_answers_with()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new IssueAccessToken("dashboard", AccessPermissions.Observe, null, Operator));
        await store.RequestAsync(new SelectProxy("Exit", "seattle", Operator));
        var asked = DateTimeOffset.UtcNow.AddSeconds(-1);

        var now = (await store.RequestAsync(new VerifyAuditTrail())).Value;
        var unverified = (await store.RequestAsync(new GetRecentControlAudit(50))).Value;

        Assert.Equal((true, 2L, null), (now.Intact, now.EntriesChecked, now.FirstBreak));
        Assert.InRange(now.AsOf, asked, DateTimeOffset.UtcNow.AddSeconds(1));
        Assert.Null(unverified.Integrity);
        Assert.Equal(2, unverified.Entries.Count);

        var kept = (await store.InScopeAsync<IMessageBus, Result<AuditIntegrityDto, Error>>(bus => bus.InvokeAsync<Result<AuditIntegrityDto, Error>>(new RefreshAuditIntegrity()))).Value;
        await store.RequestAsync(new SelectProxy("Exit", "tokyo", Operator));
        await ByHandAsync(store, "DELETE FROM control_audit_entries WHERE sequence = 2");
        var later = (await store.RequestAsync(new VerifyAuditTrail())).Value;
        var trail = (await store.RequestAsync(new GetRecentControlAudit(50))).Value;

        // The trail answers with what the upkeep found, as old as it is. Verifying now found something else,
        // and did not move it; and neither is in the audit trail.
        Assert.Equal(new AuditIntegrityDto(Intact: true, kept.AsOf, EntriesChecked: 2, FirstBreak: null), trail.Integrity);
        Assert.Equal((false, 1L, new AuditBreakDto(2, AuditBreakKind.Removed)), (later.Intact, later.EntriesChecked, later.FirstBreak));
        Assert.Equal([ControlActionKind.SelectProxy, ControlActionKind.IssueAccessToken], trail.Entries.Select(entry => entry.Action));
        Assert.Equal(3, (await ExtentAsync(store)).Recorded);
    }

    // A store that refuses the walk is answered as a failure, in SwitchBoard's words and with none of the
    // store's own.
    [Fact]
    public async Task Through_the_bus_a_store_that_refuses_the_walk_is_a_failure_and_not_thrown()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await ByHandAsync(store, "ALTER TABLE control_audit_entries RENAME TO somewhere_else");

        var now = await store.RequestAsync(new VerifyAuditTrail());
        var upkeep = await store.InScopeAsync<IMessageBus, Result<AuditIntegrityDto, Error>>(bus => bus.InvokeAsync<Result<AuditIntegrityDto, Error>>(new RefreshAuditIntegrity()));

        var refused = Assert.IsType<StoreUnavailableError>(now.Error);
        Assert.Equal("The audit trail was not verified: the store refused (SQLite result code 1).", refused.Message);
        Assert.Equal(refused, upkeep.Error);
    }

    // SECURITY INVARIANT: a trail that does not verify is evidence, not an outage. Run as the daemon runs it,
    // the upkeep says it once, as an error with the place and the kind, and again only when what is found
    // changes; and all the while entries are recorded and the trail is read.
    [Fact]
    public async Task Run_as_the_daemon_runs_it_a_trail_that_does_not_verify_is_said_once_and_stops_nothing()
    {
        var (host, log, databasePath, parent) = Composed();
        using var _ = host;
        try
        {
            await host.StartAsync();
            await InScopeAsync<DatabaseMigrator, IReadOnlyList<string>>(host, migrator => migrator.MigrateAsync(CancellationToken.None));
            Task<Result<TResponse, Error>> SendAsync<TResponse>(IRequest<TResponse> request) =>
                InScopeAsync<IMessageBus, Result<TResponse, Error>>(host, bus => bus.RequestAsync(request));

            foreach (var proxy in new[] { "seattle", "tokyo", "seattle", "tokyo", "seattle" })
            {
                Assert.True((await SendAsync(new SelectProxy("Exit", proxy, Operator))).IsSuccess);
            }

            // Intact: the daemon's first step says nothing, and neither does the next day's.
            Assert.Empty(await SaidByOneStepOfUpkeepAsync(host, log));
            Assert.Empty(await SaidByOneStepOfUpkeepAsync(host, log));
            Assert.Equal((true, 5L), ((await SendAsync(new GetRecentControlAudit(50))).Value.Integrity!.Intact, (await SendAsync(new GetRecentControlAudit(50))).Value.Integrity!.EntriesChecked));

            // Someone edits an entry in the store.
            await ByHandAsync(databasePath, "UPDATE control_audit_entries SET requested_value = 'DIRECT' WHERE sequence = 4");

            var said = Assert.Single(await SaidByOneStepOfUpkeepAsync(host, log));
            Assert.Equal(
                (typeof(RefreshAuditIntegrity).FullName, LogLevel.Error,
                    "The audit trail does not verify. The first break is at entry 4, and is of the kind Altered: what the entry says does not match the link it carries. "
                    + "The 3 entries before it follow from each other; what the trail holds from that entry on is not vouched for. Entries go on being recorded."),
                said);

            // Nothing is stopped by it: a control action is taken and recorded, and the trail is read, with
            // what was found.
            Assert.True((await SendAsync(new SelectProxy("Exit", "tokyo", Operator))).IsSuccess);
            var trail = (await SendAsync(new GetRecentControlAudit(50))).Value;
            Assert.Equal(6, trail.Entries.Count);
            Assert.Equal((false, 3L, new AuditBreakDto(4, AuditBreakKind.Altered)), (trail.Integrity!.Intact, trail.Integrity.EntriesChecked, trail.Integrity.FirstBreak));

            // The next day, and the day after, it is the same finding, and is not said again.
            Assert.Empty(await SaidByOneStepOfUpkeepAsync(host, log));
            Assert.Empty(await SaidByOneStepOfUpkeepAsync(host, log));

            // Then an earlier entry is taken out: what is found has changed, and is said.
            await ByHandAsync(databasePath, "DELETE FROM control_audit_entries WHERE sequence = 2");
            var changed = Assert.Single(await SaidByOneStepOfUpkeepAsync(host, log));
            Assert.Equal(LogLevel.Error, changed.Level);
            Assert.Contains("The first break is at entry 2, and is of the kind Removed: the number is missing from the trail.", changed.Text, StringComparison.Ordinal);
            Assert.Empty(await SaidByOneStepOfUpkeepAsync(host, log));
        }
        finally
        {
            await host.StopAsync();
            CloseConnectionsOf(host);
            Directory.Delete(parent, recursive: true);
        }
    }

    // ---- what a walk costs ----------------------------------------------------------------------------------------

    // One pass in the order of the numbers, along their index, read of one moment, and nothing written: not a
    // row, and no lock that would hold a writer up.
    [Fact]
    public async Task A_walk_is_one_pass_along_the_index_of_the_numbers_and_writes_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await AppendAsync(store, Entries(1, 30));

        var (found, statements) = await WatchedAsync<IControlAuditRepository, Result<AuditTrailIntegrity, Error>>(
            store, repository => repository.VerifyAsync(CancellationToken.None));

        Assert.Equal(Intact(30), found.Value);
        Assert.Equal(4, statements.Count);
        Assert.Equal(("BEGIN", "COMMIT"), (statements[0], statements[3]));
        Assert.All(statements[1..3], statement => Assert.StartsWith("SELECT", statement, StringComparison.Ordinal));
        Assert.EndsWith("FROM control_audit_entries ORDER BY sequence", statements[2], StringComparison.Ordinal);

        // The entries are read by going along the index of their numbers, which is the order they are handed
        // over in: nothing is sorted, and nothing is held.
        var plan = await ByHandAsync(store, $"EXPLAIN QUERY PLAN {statements[2]}");
        Assert.EndsWith("SCAN control_audit_entries USING INDEX IX_control_audit_entries_sequence", Assert.Single(plan), StringComparison.Ordinal);

        // While another program holds the store's write lock, the trail is still walked.
        await using var holder = new SqliteConnection($"Data Source={store.DatabasePath}");
        await holder.OpenAsync();
        await using (var hold = holder.CreateCommand())
        {
            hold.CommandText = "BEGIN IMMEDIATE";
            await hold.ExecuteNonQueryAsync();
        }

        Assert.Equal(Intact(30), await WalkAsync(store));
    }

    // The trail's cap is a hundred thousand entries unless a setting says otherwise. One walk along a trail of
    // that many, on a real file, is held to the budget; the time it took is written to the test's output. The
    // entries are written by hand, in the shape the store keeps them in, with the numbers the step that appends
    // gives and the links the model makes, because appending this many one at a time would take the test
    // longer than everything else in it.
    [Fact]
    public async Task One_walk_along_a_trail_at_its_cap_stays_within_its_budget()
    {
        const int Recorded = ControlAuditConsts.DefaultCap;
        await using var store = await TemporaryStore.CreateAsync();

        await using (var connection = new SqliteConnection($"Data Source={store.DatabasePath}"))
        {
            await connection.OpenAsync();
            await using var step = connection.BeginTransaction();
            await using var insert = connection.CreateCommand();
            insert.Transaction = step;
            insert.CommandText = $"INSERT INTO control_audit_entries (sequence, {Columns}) VALUES (@sequence, @occurredAt, @actorKind, @actorTokenId, @actorName, @action, @target, @previousValue, @requestedValue, @outcome, @reason, @id, @link, @requestId, @operationId, @encodingVersion)";
            var values = new[] { "@sequence", "@occurredAt", "@actorKind", "@actorTokenId", "@actorName", "@action", "@target", "@previousValue", "@requestedValue", "@outcome", "@reason", "@id", "@link", "@requestId", "@operationId", "@encodingVersion" }
                .ToDictionary(name => name, name => insert.Parameters.Add(new SqliteParameter { ParameterName = name }));

            var before = AuditLink.Origin;
            for (var number = 1; number <= Recorded; number++)
            {
                var entry = Entry(number);
                before = before.Then(number, entry.Content);
                values["@sequence"].Value = number;
                values["@occurredAt"].Value = entry.OccurredAt.ToUnixTimeMilliseconds();
                values["@actorKind"].Value = (int)entry.ActorKind;
                values["@actorTokenId"].Value = entry.ActorTokenId is { } token ? token.Value.ToString().ToUpperInvariant() : DBNull.Value as object;
                values["@actorName"].Value = entry.ActorName;
                values["@action"].Value = (int)entry.Action;
                values["@target"].Value = entry.Target;
                values["@previousValue"].Value = (object?)entry.PreviousValue ?? DBNull.Value;
                values["@requestedValue"].Value = (object?)entry.RequestedValue ?? DBNull.Value;
                values["@outcome"].Value = (int)entry.Outcome;
                values["@reason"].Value = (object?)entry.Reason ?? DBNull.Value;
                values["@id"].Value = entry.Id.Value.ToString().ToUpperInvariant();
                values["@link"].Value = before.ToArray();
                values["@requestId"].Value = (object?)entry.RequestId?.ToString().ToUpperInvariant() ?? DBNull.Value;
                values["@operationId"].Value = (object?)entry.OperationId?.ToString().ToUpperInvariant() ?? DBNull.Value;
                values["@encodingVersion"].Value = entry.EncodingVersion;
                await insert.ExecuteNonQueryAsync();
            }

            await using var keep = connection.CreateCommand();
            keep.Transaction = step;
            keep.CommandText = $"INSERT INTO control_audit_chain_end (id, sequence) VALUES (1, {Recorded})";
            await keep.ExecuteNonQueryAsync();
            await step.CommitAsync();
        }

        var megabytes = new FileInfo(store.DatabasePath).Length / (1024d * 1024d);

        // Once to have the file read and the code made ready, as a daemon that has been up has them; then timed.
        Assert.Equal(Intact(Recorded), await WalkAsync(store));
        var took = new List<TimeSpan>();
        for (var pass = 1; pass <= 5; pass++)
        {
            var timed = Stopwatch.StartNew();
            var found = await WalkAsync(store);
            timed.Stop();
            Assert.Equal(Intact(Recorded), found);
            took.Add(timed.Elapsed);
        }

        output.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"One walk along {Recorded} entries in a file of {megabytes:0.0} MB took {took.Min().TotalMilliseconds:0} ms at best, {took.Order().ElementAt(2).TotalMilliseconds:0} ms in the middle, and {took.Max().TotalMilliseconds:0} ms at worst, of five."));

        Assert.True(
            took.Min() < TimeSpan.FromSeconds(ControlAuditConsts.VerificationBudgetSeconds),
            $"One walk along {Recorded} entries took {took.Min().TotalMilliseconds:0} ms; its budget is {ControlAuditConsts.VerificationBudgetSeconds} s.");

        // The last entry edited: the whole trail is walked before it is found, and it is found.
        await ByHandAsync(store, $"UPDATE control_audit_entries SET outcome = 3 WHERE sequence = {Recorded}");
        Assert.Equal(Broken(Recorded - 1, Recorded, AuditBreakKind.Altered), await WalkAsync(store));
    }
}
