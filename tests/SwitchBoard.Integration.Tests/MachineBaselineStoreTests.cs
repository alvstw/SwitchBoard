using System.Diagnostics;
using System.Text;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The baseline on a real store: the machine module's own tables in the one database, migrated with the
/// platform's, written whole for each set that is approved, and read as input. The watched sets are read by a
/// stand-in of the test's, with made-up members, on a version of macOS the test names.
/// </summary>
public sealed class MachineBaselineStoreTests
{
    private const string SetInto = "INSERT INTO machine_baseline_set (id, watched_set, approved_at, approved_by, approved_on) VALUES";
    private const string MemberInto = "INSERT INTO machine_baseline_member (id, set_id, identity, fingerprint) VALUES";
    private const string SetId = "01900000-0000-7000-8000-000000000001";
    private const string MemberId = "01900000-0000-7000-8000-000000000010";
    private const string Digest = "0000000000000000000000000000000000000000000000000000000000000000";
    private const string UpperDigest = "ABCDEF0000000000000000000000000000000000000000000000000000000000";
    private const string ASet = $"{SetInto} ('{SetId}', 1, 1760000000000, 'someone', NULL)";

    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "test-operator");

    private readonly StandInSet _launchItems = new(WatchedSet.LaunchItems, Made("com.example.agent"), Made("com.example.helper"));

    private static Member Made(string label, string content = "first") => new(
        MemberIdentity.Create($"{label} /Library/Application Support/Example/{label} (Example Developer, ABCDE12345)").Value,
        Fingerprint.Of(Encoding.UTF8.GetBytes($"{label}|{content}")));

    // How long a test waits for what it is testing before it fails. Only a test that would never end waits so long.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    private Task<TemporaryStore> StoreAsync(bool migrate = true) => TemporaryStore.CreateAsync(migrate, services => StandIns(services, _launchItems));

    private static void StandIns(IServiceCollection services, StandInSet set)
    {
        services.RemoveAll<IRunningSystem>();
        services.AddSingleton<IRunningSystem>(new StandInSystem());
        services.AddSingleton<IWatchedSetSource>(set);
    }

    private static async Task<List<T>> QueryAsync<T>(TemporaryStore store, string sql, Func<SqliteDataReader, T> read)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath};Mode=ReadOnly");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<T>();
        while (await reader.ReadAsync())
        {
            rows.Add(read(reader));
        }

        return rows;
    }

    private static async Task<int> WriteByHandAsync(TemporaryStore store, string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath};Pooling=False");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return await command.ExecuteNonQueryAsync();
    }

    private static async Task<TamperingDto> ShownAsync(TemporaryStore store) => (await store.RequestAsync(new GetTampering())).Value;

    private static Task<Result<MachineBaseline, Error>> BaselineAsync(TemporaryStore store) =>
        store.InScopeAsync<IBaselineRepository, Result<MachineBaseline, Error>>(baselines => baselines.GetAsync(CancellationToken.None));

    private static async Task<TamperingDto> ApprovedAsync(TemporaryStore store)
    {
        var shown = await ShownAsync(store);
        var approved = await store.RequestAsync(new ApproveMachineBaseline(shown.Digest, Operator));
        Assert.True(approved.IsSuccess, approved.IsFailure ? approved.Error.Message : null);
        return approved.Value;
    }

    private static Task<List<string>> MembersAsync(TemporaryStore store) => QueryAsync(
        store,
        "SELECT identity FROM machine_baseline_member ORDER BY identity",
        reader => reader.GetString(0));

    private static WatchedSetDto LaunchItems(TamperingDto answer) => answer.Sets.Single(set => set.Set == WatchedSet.LaunchItems);

    // ---- whose tables --------------------------------------------------------------------------------------------

    [Fact]
    public async Task The_machine_module_has_its_own_tables_and_its_own_record_of_migrations_in_the_one_database()
    {
        await using var store = await StoreAsync();

        var tables = await QueryAsync(store, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name", reader => reader.GetString(0));
        var machines = await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory_Machine ORDER BY MigrationId", reader => reader.GetString(0));

        Assert.Contains("machine_baseline_set", tables);
        Assert.Contains("machine_baseline_member", tables);
        Assert.Contains("network_recovery_policy", tables);
        Assert.Equal([Released, Bounded], machines);
        Assert.Equal(
            ["approved_at", "approved_by", "approved_on", "id", "watched_set"],
            (await QueryAsync(store, "SELECT name FROM pragma_table_info('machine_baseline_set')", reader => reader.GetString(0))).Order());
        Assert.Equal(
            ["fingerprint", "id", "identity", "set_id"],
            (await QueryAsync(store, "SELECT name FROM pragma_table_info('machine_baseline_member')", reader => reader.GetString(0))).Order());
    }

    [Fact]
    public async Task A_store_made_before_the_module_had_tables_gains_them_and_keeps_what_it_held()
    {
        await using var store = await MadeByAnEarlierReleaseAsync(machineUpTo: null);
        await store.RequestAsync(new IssueAccessToken("kept", AccessPermissions.Observe, null, Operator));
        Assert.Empty(await QueryAsync(store, "SELECT name FROM sqlite_master WHERE name LIKE '%machine%'", reader => reader.GetString(0)));

        var applied = await store.MigrateAsync();

        Assert.Equal([Released, Bounded], applied);
        Assert.Null((await ShownAsync(store)).ApprovedAt);
        Assert.Equal("kept", Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value).Name);
        Assert.Empty(await store.MigrateAsync());
    }

    // What an installed Mac holds: a store the release that first carried the module's tables made, by its own
    // migration, with no row in them. It gains the later migration, and nothing else of it changes.
    [Fact]
    public async Task A_store_made_by_the_released_migration_and_holding_no_row_is_brought_up_to_date()
    {
        await using var store = await MadeByAnEarlierReleaseAsync(machineUpTo: Released);
        await store.RequestAsync(new IssueAccessToken("kept", AccessPermissions.Observe, null, Operator));
        Assert.Equal(
            ReleasedTables.Split("CREATE ", StringSplitOptions.RemoveEmptyEntries).Select(Spaced).Where(sql => sql.StartsWith("TABLE", StringComparison.Ordinal)).Order(StringComparer.Ordinal),
            (await TablesAsync(store)).Select(sql => Spaced(sql["CREATE ".Length..])).Order(StringComparer.Ordinal));

        var applied = await store.MigrateAsync();

        Assert.Equal([Bounded], applied);
        Assert.All(await TablesAsync(store), sql => Assert.Contains("CAST(", sql, StringComparison.Ordinal));
        Assert.Empty(await MembersAsync(store));
        Assert.Null((await ShownAsync(store)).ApprovedAt);
        Assert.Equal("kept", Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value).Name);
        Assert.Equal([Released, Bounded], await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory_Machine ORDER BY MigrationId", reader => reader.GetString(0)));
        Assert.Empty(await store.MigrateAsync());
    }

    // A store as an earlier release left it, made by that release's own migrations and not by taking anything away
    // from a newer one: the platform's and every other owner's as they are, and the module's up to the migration
    // named, or none of them. The composition is this release's, as it is when this release opens that store.
    private async Task<TemporaryStore> MadeByAnEarlierReleaseAsync(string? machineUpTo)
    {
        Type? machine = null;
        var store = await TemporaryStore.CreateAsync(migrate: false, services =>
        {
            StandIns(services, _launchItems);
            machine = services.Select(service => service.ServiceType)
                .Single(type => type.IsSubclassOf(typeof(DbContext)) && type.Assembly.GetName().Name == "SwitchBoard.Machine.Persistence");
        });

        await store.InScopeAsync<IServiceProvider>(async provider =>
        {
            var others = provider.GetServices<IStoreMigration>().Where(owner => owner.GetType().Assembly != machine!.Assembly).ToList();
            await new DatabaseMigrator(provider.GetRequiredService<SwitchBoardDbContext>(), provider.GetRequiredService<SwitchBoardStorage>(), others)
                .MigrateAsync(CancellationToken.None);
            if (machineUpTo is not null)
            {
                await ((DbContext)provider.GetRequiredService(machine!)).GetService<IMigrator>().MigrateAsync(machineUpTo);
            }
        });

        return store;
    }

    private static string Spaced(string sql) => string.Join(' ', sql.Split((char[])[' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries)).TrimEnd(';');

    // SECURITY INVARIANT: nothing approves but a person. A store that was only brought up to date holds no
    // baseline, and reading the sets, however often, writes none.
    [Fact]
    public async Task A_store_that_was_just_created_holds_no_baseline_and_reading_writes_none()
    {
        await using var store = await StoreAsync();

        var shown = await ShownAsync(store);
        await store.InScopeAsync<IInventoryRecord>(record => record.ReadNowAsync(CancellationToken.None));
        await ShownAsync(store);

        Assert.Null(shown.ApprovedAt);
        Assert.Equal(SetState.NotApproved, LaunchItems(shown).State);
        Assert.Empty(await QueryAsync(store, "SELECT watched_set FROM machine_baseline_set", reader => reader.GetInt64(0)));
        Assert.Empty(await MembersAsync(store));
    }

    // ---- approve and read ----------------------------------------------------------------------------------------

    [Fact]
    public async Task What_is_approved_is_stored_and_read_back_as_approved_and_the_approval_is_audited()
    {
        await using var store = await StoreAsync();

        var approved = await ApprovedAsync(store);

        Assert.Equal(SetState.AsApproved, LaunchItems(approved).State);
        Assert.Equal(new SetApprovalDto(approved.ApprovedAt!.Value, "test-operator", "27.0.1"), LaunchItems(approved).Approval);
        Assert.Equal(_launchItems.Members.Select(member => member.Identity.Value).Order(StringComparer.Ordinal), await MembersAsync(store));
        Assert.Equal(SetState.AsApproved, LaunchItems(await ShownAsync(store)).State);

        var ids = await QueryAsync(
            store,
            "SELECT id FROM machine_baseline_set UNION ALL SELECT id FROM machine_baseline_member",
            reader => Guid.Parse(reader.GetString(0)));
        Assert.Equal(3, ids.Count);
        Assert.All(ids, id => Assert.Equal(7, id.Version));

        var audit = (await store.RequestAsync(new GetRecentControlAudit(10))).Value;
        var entry = Assert.Single(audit.Entries, entry => entry.Action == ControlActionKind.ApproveMachineBaseline);
        Assert.Equal((ControlOutcome.Succeeded, "machine baseline", "never"), (entry.Outcome, entry.Target, entry.PreviousValue));
    }

    // The command and the daemon do not talk to each other. Both run the same module on the same store: what one
    // approves, the other holds the sets against.
    [Fact]
    public async Task What_one_program_approves_another_holds_the_sets_against()
    {
        await using var command = await StoreAsync();
        await ApprovedAsync(command);

        await using var daemon = await TemporaryStore.OpenAsync(command.DataDirectory, services =>
        {
            services.RemoveAll<IRunningSystem>();
            services.AddSingleton<IRunningSystem>(new StandInSystem());
            services.AddSingleton<IWatchedSetSource>(new StandInSet(WatchedSet.LaunchItems, Made("com.example.agent")));
        });

        var held = LaunchItems(await ShownAsync(daemon));
        Assert.Equal(SetState.Changed, held.State);
        Assert.Equal(MemberChangeKind.Removed, Assert.Single(held.Changes).Kind);
    }

    // SECURITY INVARIANT: a set that is approved is stored whole, in place of what was stored of it. Nothing of
    // the approval before is left among its members.
    [Fact]
    public async Task Approving_again_stores_the_set_whole_in_place_of_what_was_stored_of_it()
    {
        await using var store = await StoreAsync();
        await ApprovedAsync(store);
        _launchItems.Members = [Made("com.example.agent", "second"), Made("com.example.added")];
        await store.InScopeAsync<IInventoryRecord>(record => record.ReadNowAsync(CancellationToken.None));

        var approved = await ApprovedAsync(store);

        Assert.Equal(SetState.AsApproved, LaunchItems(approved).State);
        Assert.Equal(_launchItems.Members.Select(member => member.Identity.Value).Order(StringComparer.Ordinal), await MembersAsync(store));
        Assert.Equal(
            _launchItems.Members.Select(member => member.Fingerprint.Value).Order(StringComparer.Ordinal),
            await QueryAsync(store, "SELECT fingerprint FROM machine_baseline_member ORDER BY fingerprint", reader => reader.GetString(0)));
        Assert.Single(await QueryAsync(store, "SELECT watched_set FROM machine_baseline_set", reader => reader.GetInt64(0)));
    }

    [Fact]
    public async Task An_approval_of_what_is_no_longer_there_is_refused_and_writes_nothing()
    {
        await using var store = await StoreAsync();
        var shown = await ShownAsync(store);
        _launchItems.Members = [.. _launchItems.Members, Made("com.example.arrived")];

        var refused = await store.RequestAsync(new ApproveMachineBaseline(shown.Digest, Operator));

        Assert.IsType<InventoryNotAsSeenError>(refused.Error);
        Assert.Empty(await MembersAsync(store));
    }

    // ---- read as input -------------------------------------------------------------------------------------------

    // What the refusals below are measured against: a set and a member as the tables hold them.
    [Fact]
    public async Task The_tables_take_what_they_hold()
    {
        await using var store = await StoreAsync();

        await WriteByHandAsync(store, $"PRAGMA foreign_keys = ON; {ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a', '{Digest}')");

        Assert.Equal(["a"], await MembersAsync(store));
    }

    // The tables say what each column holds, and refuse anything else, whoever writes it. A set is approved once,
    // a member belongs to an approval that is there, and one approval holds an identity once.
    [Theory]
    [InlineData($"{SetInto} ('short', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 'one', 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 'yesterday', 'someone', NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 1760000000000, '', NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 1760000000000, 'someone', x'00')")]
    [InlineData($"{ASet}; {SetInto} ('01900000-0000-7000-8000-000000000002', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{ASet}; {MemberInto} ('short', '{SetId}', 'a', '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', 'short', 'a', '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', '', '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a', '{UpperDigest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a', '{Digest}0')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a', '{Digest}'), ('01900000-0000-7000-8000-000000000011', '{SetId}', 'a', '{Digest}')")]
    [InlineData($"{MemberInto} ('{MemberId}', '{SetId}', 'a', '{Digest}')")]
    [InlineData($"{SetInto} ('01900000-0000-4000-8000-000000000001', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('01900000-0000-7000-c000-000000000001', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('0190000A-0000-7000-8000-000000000001', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('{SetId}' || char(0) || 'x', 1, 1760000000000, 'someone', NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 1760000000000, 'someone' || char(0) || hex(zeroblob(1000)), NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 1760000000000, CAST(x'61c0' || unhex(replace(hex(zeroblob(600)), '00', '80')) AS TEXT), NULL)")]
    [InlineData($"{SetInto} ('{SetId}', 1, 1760000000000, 'someone', '27.0.1' || char(0) || 'x')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}' || char(0) || 'x', '{SetId}', 'a', '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a' || char(0) || hex(zeroblob(5000)), '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', CAST(x'61c0' || unhex(replace(hex(zeroblob(9000)), '00', '80')) AS TEXT), '{Digest}')")]
    [InlineData($"{ASet}; {MemberInto} ('{MemberId}', '{SetId}', 'a', '{Digest}' || char(0) || 'x')")]
    public async Task The_tables_refuse_what_they_do_not_hold(string sql)
    {
        await using var store = await StoreAsync();

        await Assert.ThrowsAsync<SqliteException>(() => WriteByHandAsync(store, $"PRAGMA foreign_keys = ON; {sql}"));
    }

    // SECURITY INVARIANT: the rows are read as input. A row written around the tables' checks or their keys is
    // not approved where anything of it is not understood: the set stands not approved, or the member as added,
    // and never as approved. Approving again writes it right.
    [Theory]
    [InlineData("UPDATE machine_baseline_set SET approved_at = 'yesterday'", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_at = 1.5", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_by = x'41'", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_by = ''", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET watched_set = 99", SetState.NotApproved)]
    [InlineData("PRAGMA foreign_keys = OFF; UPDATE machine_baseline_set SET id = 'not-a-uuid-0000-0000-0000-000000000000'", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_on = CAST(approved_on AS BLOB)", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_on = 'twenty-seven'", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_by = ' ' || approved_by", SetState.NotApproved)]
    [InlineData("PRAGMA foreign_keys = OFF; UPDATE machine_baseline_set SET id = upper(id); UPDATE machine_baseline_member SET set_id = upper(set_id)", SetState.NotApproved)]
    [InlineData("PRAGMA foreign_keys = OFF; UPDATE machine_baseline_set SET id = substr(id, 1, 14) || '4' || substr(id, 16); UPDATE machine_baseline_member SET set_id = substr(set_id, 1, 14) || '4' || substr(set_id, 16)", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_member SET fingerprint = upper(fingerprint)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET identity = identity || char(8238)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET id = substr('not-a-uuid-' || identity, 1, 36)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET id = CAST(id AS BLOB)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET id = upper(id)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET id = '00000000-0000-0000-0000-000000000000' WHERE rowid = (SELECT min(rowid) FROM machine_baseline_member)", SetState.Changed)]
    [InlineData("PRAGMA foreign_keys = OFF; UPDATE machine_baseline_member SET set_id = '01900000-0000-7000-8000-000000000099'", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_set SET approved_by = CAST(CAST(approved_by AS BLOB) || x'ff' AS TEXT)", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_set SET approved_on = CAST(CAST(approved_on AS BLOB) || x'c0' AS TEXT)", SetState.NotApproved)]
    [InlineData("UPDATE machine_baseline_member SET identity = CAST(CAST(identity AS BLOB) || x'ff' AS TEXT) WHERE rowid = (SELECT min(rowid) FROM machine_baseline_member)", SetState.Changed)]
    [InlineData("UPDATE machine_baseline_member SET identity = CAST(x'eda080' AS TEXT) WHERE rowid = (SELECT min(rowid) FROM machine_baseline_member)", SetState.Changed)]
    public async Task A_row_written_around_the_checks_is_not_taken_as_approved(string sql, SetState stands)
    {
        await using var store = await StoreAsync();
        await ApprovedAsync(store);

        await store.WriteAroundTheChecksAsync(sql);
        var held = LaunchItems(await ShownAsync(store));

        Assert.Equal(stands, held.State);
        Assert.All(held.Changes, change => Assert.Equal(MemberChangeKind.Added, change.Kind));

        var baseline = (await BaselineAsync(store)).Value;
        Assert.True(baseline.NotUnderstood > 0);

        Assert.Equal(SetState.AsApproved, LaunchItems(await ApprovedAsync(store)).State);
    }

    // SECURITY INVARIANT: a stored text is taken as the text its bytes are, or not at all. The tables can say how
    // long a text is and that it holds no NUL, but not that its bytes are text: a replacement character someone
    // wrote stands as written, and bytes that are no text are not understood, never read as that character.
    [Fact]
    public async Task A_replacement_character_that_was_written_stands_and_bytes_that_are_no_text_are_not_understood()
    {
        await using var store = await StoreAsync();
        await WriteByHandAsync(
            store,
            $"PRAGMA foreign_keys = ON; {SetInto} ('{SetId}', 1, 1760000000000, 'someone' || char(65533), NULL); "
            + $"{MemberInto} ('{MemberId}', '{SetId}', 'a' || char(65533), '{Digest}'), ('01900000-0000-7000-8000-000000000011', '{SetId}', CAST(x'61ff' AS TEXT), '{Digest}')");

        var baseline = (await BaselineAsync(store)).Value;

        var held = Assert.Single(baseline.Sets);
        Assert.Equal("someone�", held.By.Value);
        Assert.Equal(["a�"], held.Members.Select(member => member.Member.Identity.Value));
        Assert.Equal(1, baseline.NotUnderstood);

        await WriteByHandAsync(store, "UPDATE machine_baseline_set SET approved_by = CAST(x'736f6d656f6e65ff' AS TEXT)");

        Assert.Empty((await BaselineAsync(store)).Value.Sets);
    }

    // SECURITY INVARIANT: where the module's tables are not there, the baseline cannot be read: reading fails,
    // and is never answered with some baseline, or with none. The failure is a value, which says what was not
    // done and holds none of the store's own words, and nothing is approved.
    [Fact]
    public async Task Where_the_modules_tables_are_not_there_the_baseline_cannot_be_read()
    {
        await using var store = await StoreAsync();
        var shown = await ShownAsync(store);
        await WriteByHandAsync(store, "DROP TABLE machine_baseline_member; DROP TABLE machine_baseline_set");

        var read = await BaselineAsync(store);
        var answered = await store.RequestAsync(new GetTampering());
        var approved = await store.RequestAsync(new ApproveMachineBaseline(shown.Digest, Operator));

        Assert.All([read.Error, answered.Error, approved.Error], error => Assert.IsType<StoreUnavailableError>(error));
        Assert.All([read.Error, answered.Error, approved.Error], error => Assert.Contains("does not hold the baseline's tables", error.Message, StringComparison.Ordinal));
        Assert.DoesNotContain("no such table", approved.Error.Message, StringComparison.OrdinalIgnoreCase);
    }

    // Something else holding the store is a failure handed back, once the wait for it is over: nothing is
    // approved, and the store is as it was. The store keeps a write-ahead log, in which a writer holds up no
    // reader: the baseline is still read meanwhile, as it was before the writer began.
    [Fact]
    public async Task A_store_held_by_something_else_is_a_failure_handed_back_and_nothing_is_approved()
    {
        await using var store = await StoreAsync();
        var shown = await ShownAsync(store);
        await using var holder = new SqliteConnection($"Data Source={store.DatabasePath};Pooling=False");
        await holder.OpenAsync();
        await using (var hold = holder.CreateCommand())
        {
            hold.CommandText = $"BEGIN IMMEDIATE; {ASet}";
            await hold.ExecuteNonQueryAsync();
        }

        var approved = await store.InScopeAsync<IBaselineRepository, Result<bool, Error>>(baselines => baselines.ApproveAsync<bool>(
            _ => throw new InvalidOperationException("Nothing is decided where the store's write lock was not had."),
            CancellationToken.None));
        var read = await BaselineAsync(store);
        await using (var release = holder.CreateCommand())
        {
            release.CommandText = "ROLLBACK";
            await release.ExecuteNonQueryAsync();
        }

        Assert.IsType<StoreUnavailableError>(approved.Error);
        Assert.Contains("Nothing was approved: the store is held by something else", approved.Error.Message, StringComparison.Ordinal);
        Assert.Empty(read.Value.Sets);
        Assert.Null((await ShownAsync(store)).ApprovedAt);
        Assert.Null(shown.ApprovedAt);
    }

    // A store that is not there is a failure handed back, and is not made again in its place.
    [Fact]
    public async Task A_store_that_is_not_there_is_a_failure_handed_back()
    {
        await using var store = await StoreAsync();
        StorePools.CloseFor(store.DatabasePath);
        Directory.Delete(store.DataDirectory, recursive: true);

        var read = await BaselineAsync(store);

        Assert.IsType<StoreUnavailableError>(read.Error);
        Assert.False(Directory.Exists(store.DataDirectory));
    }

    // Being stopped is not a failure of the store: it stays what it is.
    [Fact]
    public async Task A_read_that_is_stopped_is_stopped_and_not_a_failure_of_the_store()
    {
        await using var store = await StoreAsync();
        using var stopped = new CancellationTokenSource();
        await stopped.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.InScopeAsync<IBaselineRepository, Result<MachineBaseline, Error>>(baselines => baselines.GetAsync(stopped.Token)));
    }

    // SECURITY INVARIANT: a text is read only where it is bounded whole. The store counts a text's characters only
    // as far as its first NUL, so a short name with a long tail behind a NUL would pass a bound on characters
    // alone, and be read whole into the program before the model refused it.
    [Fact]
    public async Task A_text_with_a_long_tail_behind_a_NUL_is_not_read_into_the_program()
    {
        const int Tail = 8_000_000;
        await using var store = await StoreAsync();
        await ApprovedAsync(store);
        await store.WriteAroundTheChecksAsync(
            $"UPDATE machine_baseline_set SET approved_by = approved_by || char(0) || hex(zeroblob({Tail})); "
            + $"UPDATE machine_baseline_member SET identity = identity || char(0) || hex(zeroblob({Tail})) WHERE rowid = (SELECT min(rowid) FROM machine_baseline_member)");

        // The store answers at once, on the thread that asks, so what the read takes is what this thread allocates.
        var before = GC.GetAllocatedBytesForCurrentThread();
        var reading = BaselineAsync(store);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(reading.IsCompleted);
        Assert.Empty((await reading).Value.Sets);
        Assert.InRange(allocated, 0, Tail / 4);
    }

    // ---- brought up to date from the tables as released ----------------------------------------------------------

    // The tables exactly as the first migration of the module made them, in the release that first carried them.
    private const string ReleasedTables = """
        CREATE TABLE "machine_baseline_set" (
            "id" TEXT NOT NULL CONSTRAINT "PK_machine_baseline_set" PRIMARY KEY,
            "watched_set" INTEGER NOT NULL,
            "approved_at" INTEGER NOT NULL,
            "approved_by" TEXT NOT NULL,
            "approved_on" TEXT NULL,
            CONSTRAINT "CK_machine_baseline_set_approved_at_is_an_instant" CHECK (typeof(approved_at) = 'integer' AND approved_at BETWEEN -62135596800000 AND 253402300799999),
            CONSTRAINT "CK_machine_baseline_set_approved_by_is_a_name" CHECK (typeof(approved_by) = 'text' AND length(approved_by) BETWEEN 1 AND 128),
            CONSTRAINT "CK_machine_baseline_set_approved_on_is_a_version" CHECK (approved_on IS NULL OR (typeof(approved_on) = 'text' AND length(approved_on) BETWEEN 1 AND 32)),
            CONSTRAINT "CK_machine_baseline_set_id_is_a_uuid" CHECK (typeof(id) = 'text' AND length(id) = 36),
            CONSTRAINT "CK_machine_baseline_set_watched_set_is_a_number" CHECK (typeof(watched_set) = 'integer' AND watched_set BETWEEN -2147483648 AND 2147483647)
        );
        CREATE TABLE "machine_baseline_member" (
            "id" TEXT NOT NULL CONSTRAINT "PK_machine_baseline_member" PRIMARY KEY,
            "set_id" TEXT NOT NULL,
            "identity" TEXT NOT NULL,
            "fingerprint" TEXT NOT NULL,
            CONSTRAINT "CK_machine_baseline_member_fingerprint_is_a_digest" CHECK (typeof(fingerprint) = 'text' AND length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
            CONSTRAINT "CK_machine_baseline_member_id_is_a_uuid" CHECK (typeof(id) = 'text' AND length(id) = 36),
            CONSTRAINT "CK_machine_baseline_member_identity_is_bounded" CHECK (typeof(identity) = 'text' AND length(identity) BETWEEN 1 AND 2048),
            CONSTRAINT "CK_machine_baseline_member_set_id_is_a_uuid" CHECK (typeof(set_id) = 'text' AND length(set_id) = 36),
            CONSTRAINT "FK_machine_baseline_member_machine_baseline_set_set_id" FOREIGN KEY ("set_id") REFERENCES "machine_baseline_set" ("id") ON DELETE CASCADE
        );
        CREATE UNIQUE INDEX "IX_machine_baseline_member_set_id_identity" ON "machine_baseline_member" ("set_id", "identity");
        CREATE UNIQUE INDEX "IX_machine_baseline_set_watched_set" ON "machine_baseline_set" ("watched_set");
        """;

    private const string Released = "20261012092936_CreateMachineBaseline";

    // SQLITE_CONSTRAINT: a row the tables refuse.
    private const int ConstraintFailed = 19;
    private const string Bounded = "20261012170832_BoundMachineBaselineTextsWhole";

    // Puts back the tables as released, holding what the store held, and takes away the record of every later
    // migration of the module: the store is then as the released one left it, with that approval in it.
    private static Task<int> AsReleasedAsync(TemporaryStore store) => WriteByHandAsync(
        store,
        "PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE; "
        + "CREATE TABLE kept_set AS SELECT * FROM machine_baseline_set; CREATE TABLE kept_member AS SELECT * FROM machine_baseline_member; "
        + "DROP TABLE machine_baseline_member; DROP TABLE machine_baseline_set; "
        + ReleasedTables
        + "INSERT INTO machine_baseline_set (id, watched_set, approved_at, approved_by, approved_on) SELECT id, watched_set, approved_at, approved_by, approved_on FROM kept_set; "
        + "INSERT INTO machine_baseline_member (id, set_id, identity, fingerprint) SELECT id, set_id, identity, fingerprint FROM kept_member; "
        + "DROP TABLE kept_set; DROP TABLE kept_member; "
        + $"DELETE FROM __EFMigrationsHistory_Machine WHERE MigrationId <> '{Released}'; COMMIT");

    // Every value of every row of the module's tables, byte for byte.
    private static async Task<List<string>> RowsAsync(TemporaryStore store) =>
    [
        .. await QueryAsync(
            store,
            "SELECT hex(id) || ',' || hex(watched_set) || ',' || hex(approved_at) || ',' || hex(approved_by) || ',' || ifnull(hex(approved_on), 'none') FROM machine_baseline_set ORDER BY id",
            reader => reader.GetString(0)),
        .. await QueryAsync(
            store,
            "SELECT hex(id) || ',' || hex(set_id) || ',' || hex(identity) || ',' || hex(fingerprint) FROM machine_baseline_member ORDER BY id",
            reader => reader.GetString(0)),
    ];

    private static Task<List<string>> TablesAsync(TemporaryStore store) => QueryAsync(
        store,
        "SELECT sql FROM sqlite_master WHERE name IN ('machine_baseline_set', 'machine_baseline_member') ORDER BY name",
        reader => reader.GetString(0));

    [Fact]
    public async Task A_store_made_by_the_released_tables_is_brought_up_to_date_and_keeps_its_approval()
    {
        await using var store = await StoreAsync();
        var approved = LaunchItems(await ApprovedAsync(store));
        var members = await MembersAsync(store);
        await AsReleasedAsync(store);

        var applied = await store.MigrateAsync();

        Assert.Equal([Bounded], applied);
        Assert.All(await TablesAsync(store), sql => Assert.Contains("CAST(", sql, StringComparison.Ordinal));
        Assert.Equal(members, await MembersAsync(store));
        var held = LaunchItems(await ShownAsync(store));
        Assert.Equal((SetState.AsApproved, approved.Approval), (held.State, held.Approval));
        Assert.Empty(await store.MigrateAsync());
        await Assert.ThrowsAsync<SqliteException>(() => WriteByHandAsync(store, "UPDATE machine_baseline_set SET approved_by = approved_by || char(0) || 'x'"));
    }

    // A store holding what the tables now refuse was written around SwitchBoard: it is not brought up to date by
    // dropping what it holds, and is left as it was, so that what was written there is still there to be seen.
    [Fact]
    public async Task A_store_made_by_the_released_tables_that_holds_what_they_now_refuse_is_left_as_it_was()
    {
        await using var store = await StoreAsync();
        await ApprovedAsync(store);
        await AsReleasedAsync(store);
        await WriteByHandAsync(store, "UPDATE machine_baseline_set SET approved_by = approved_by || char(0) || 'x'");
        var tables = await TablesAsync(store);
        var rows = await RowsAsync(store);

        var refused = await Assert.ThrowsAsync<SqliteException>(store.MigrateAsync);

        Assert.Equal(ConstraintFailed, refused.SqliteErrorCode);
        Assert.Equal(tables, await TablesAsync(store));
        Assert.Equal(rows, await RowsAsync(store));
        Assert.Equal(
            [Released],
            await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory_Machine", reader => reader.GetString(0)));
        Assert.Empty(await QueryAsync(store, "SELECT name FROM sqlite_master WHERE name LIKE 'ef_temp_%'", reader => reader.GetString(0)));
    }

    // ---- two approvals at once -----------------------------------------------------------------------------------

    // SECURITY INVARIANT: of two approvals at once, the slower is refused, whichever program each is in. Each
    // reads the baseline's revision before it reads the sets afresh, and is held against it again under the
    // store's write lock, which every program takes: the approval written first stands, and the other stores
    // nothing.
    [Fact]
    public async Task Of_two_approvals_at_once_in_two_programs_the_slower_is_refused_and_the_other_stands()
    {
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var slowerMayGoOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var held = 0;
        await using var store = await TemporaryStore.CreateAsync(services: services =>
        {
            StandIns(services, _launchItems);
            BeforeEachApproval(services, async () =>
            {
                if (Interlocked.Exchange(ref held, 1) == 0)
                {
                    reached.SetResult();
                    await slowerMayGoOn.Task.WaitAsync(Limit);
                }
            });
        });
        await using var other = await TemporaryStore.OpenAsync(store.DataDirectory, services => StandIns(services, new StandInSet(WatchedSet.LaunchItems, [.. _launchItems.Members])));
        var shown = await ShownAsync(store);

        // The slower has read the baseline and the sets, and is held as it is about to write, until the faster has.
        var slower = store.RequestAsync(new ApproveMachineBaseline(shown.Digest, Operator));
        await reached.Task.WaitAsync(Limit);
        var faster = await other.RequestAsync(new ApproveMachineBaseline((await ShownAsync(other)).Digest, new ActorDto(ActorKind.LocalOperator, null, "faster")));
        slowerMayGoOn.SetResult();
        var refused = await slower.WaitAsync(Limit);

        Assert.True(faster.IsSuccess, faster.IsFailure ? faster.Error.Message : null);
        Assert.IsType<BaselineApprovedMeanwhileError>(refused.Error);
        Assert.Equal(["faster"], await QueryAsync(store, "SELECT approved_by FROM machine_baseline_set", reader => reader.GetString(0)));
        Assert.Equal(SetState.AsApproved, LaunchItems(await ShownAsync(store)).State);
    }

    // Has every approval in this composition do something first: after it has read the baseline and the sets, and
    // before it takes the store's write lock. The store is the composition's own, and only waits for what is done.
    private static void BeforeEachApproval(IServiceCollection services, Func<Task> first)
    {
        var stored = services.Single(service => service.ServiceType == typeof(IBaselineRepository));
        services.Remove(stored);
        services.AddScoped<IBaselineRepository>(provider => new FirstDoes(
            (IBaselineRepository)ActivatorUtilities.CreateInstance(provider, stored.ImplementationType!),
            first));
    }

    // ---- read whole or not at all --------------------------------------------------------------------------------

    // SECURITY INVARIANT: the baseline is read whole or not at all. Its sets and their members are read of one
    // moment, so that an approval another program writes while they are read is all of what is read or none of
    // it: a set is never held with the members of another approval, or with none.
    [Fact]
    public async Task An_approval_written_between_reading_the_sets_and_their_members_is_all_of_what_is_read_or_none_of_it()
    {
        await using var store = await StoreAsync();
        var approved = LaunchItems(await ApprovedAsync(store));
        var another =
            "BEGIN IMMEDIATE; DELETE FROM machine_baseline_member; DELETE FROM machine_baseline_set; "
            + $"{SetInto} ('{SetId}', 1, 1760000000000, 'someone', NULL); {MemberInto} ('{MemberId}', '{SetId}', 'b', '{Digest}'); COMMIT";

        Result<MachineBaseline, Error> read;
        using (var between = new BetweenTheReads(store.DatabasePath, () => WriteByHandAsync(store, another)))
        {
            read = await BaselineAsync(store);
            await between.Written.WaitAsync(Limit);
            Assert.True(between.WrittenBetween, "The approval was not written between reading the sets and reading their members.");
        }

        var held = Assert.Single(read.Value.Sets);
        Assert.Equal(0, read.Value.NotUnderstood);
        Assert.Equal(
            held.Id.ToString() == SetId ? ["b"] : approved.Members.Select(member => member.Identity),
            held.Members.Select(member => member.Member.Identity.Value));

        var after = Assert.Single((await BaselineAsync(store)).Value.Sets);
        Assert.Equal((SetId, "b"), (after.Id.ToString(), Assert.Single(after.Members).Member.Identity.Value));
    }

    // SECURITY INVARIANT: a store that holds more than a baseline can is not read, and no approval is written over
    // it. Reading stops one row past the most there can be, and what was read is then never taken for all there is.
    [Theory]
    [InlineData(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 64) "
        + "INSERT INTO machine_baseline_set (id, watched_set, approved_at, approved_by, approved_on) "
        + "SELECT printf('01900000-0000-7000-8000-%012d', 1000 + i), 1000 + i, 1760000000000, 'someone', NULL FROM n")]
    [InlineData(
        "INSERT INTO machine_baseline_set (id, watched_set, approved_at, approved_by, approved_on) VALUES ('01900000-0000-7000-8000-000000001000', 1000, 1760000000000, 'someone', NULL); "
        + "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 32768) "
        + "INSERT INTO machine_baseline_member (id, set_id, identity, fingerprint) "
        + "SELECT printf('01900000-0000-7000-8000-%012d', 100000 + i), '01900000-0000-7000-8000-000000001000', 'm' || i, '0000000000000000000000000000000000000000000000000000000000000000' FROM n")]
    public async Task A_store_that_holds_more_than_a_baseline_can_is_not_read_and_nothing_is_approved_over_it(string beyond)
    {
        await using var store = await StoreAsync();
        await ApprovedAsync(store);
        var shown = await ShownAsync(store);
        await WriteByHandAsync(store, beyond);
        var members = await MembersAsync(store);

        var read = await BaselineAsync(store);
        var answered = await store.RequestAsync(new GetTampering());
        var approved = await store.RequestAsync(new ApproveMachineBaseline(shown.Digest, Operator));

        Assert.IsType<BaselineNotWholeError>(read.Error);
        Assert.IsType<BaselineNotWholeError>(answered.Error);
        Assert.IsType<BaselineNotWholeError>(approved.Error);
        Assert.Equal(members, await MembersAsync(store));
    }

    /// <summary>
    /// Writes the store once, by hand and on a connection of its own, at the moment the baseline's members are about
    /// to be read: after its sets were. The members are read only once that write has finished. A write that has not
    /// finished by the test's limit, or failed, is not written between the two, and the test says so.
    /// </summary>
    private sealed class BetweenTheReads : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>, IDisposable
    {
        private readonly string _databasePath;
        private readonly Func<Task> _write;
        private readonly IDisposable _listening;
        private readonly List<IDisposable> _subscriptions = [];
        private readonly TaskCompletionSource<Task> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _done;
        private volatile bool _writtenBetween;

        public BetweenTheReads(string databasePath, Func<Task> write)
        {
            _databasePath = Path.GetFullPath(databasePath);
            _write = write;
            _listening = DiagnosticListener.AllListeners.Subscribe(this);
        }

        /// <summary>The write, from when it was started to its end.</summary>
        public Task Written => _started.Task.Unwrap();

        /// <summary>Whether the write had finished, and was whole, before the members were read.</summary>
        public bool WrittenBetween => _writtenBetween;

        public void OnNext(DiagnosticListener value)
        {
            if (value.Name == DbLoggerCategory.Name)
            {
                lock (_subscriptions)
                {
                    _subscriptions.Add(value.Subscribe(this));
                }
            }
        }

        public void OnNext(KeyValuePair<string, object?> value)
        {
            if (value.Key == RelationalEventId.CommandExecuting.Name
                && value.Value is CommandEventData { Command: { Connection.DataSource: { } source } command }
                && command.CommandText.StartsWith("SELECT", StringComparison.Ordinal)
                && command.CommandText.Contains("FROM machine_baseline_member", StringComparison.Ordinal)
                && string.Equals(Path.GetFullPath(source), _databasePath, StringComparison.Ordinal)
                && Interlocked.Exchange(ref _done, 1) == 0)
            {
                var writing = Task.Run(_write);
                _started.SetResult(writing);
                _writtenBetween = ((IAsyncResult)writing).AsyncWaitHandle.WaitOne(Limit) && writing.IsCompletedSuccessfully;
            }
        }

        public void OnCompleted()
        {
        }

        public void OnError(Exception error)
        {
        }

        public void Dispose()
        {
            _listening.Dispose();
            lock (_subscriptions)
            {
                _subscriptions.ForEach(subscription => subscription.Dispose());
            }
        }
    }

    /// <summary>A watched set that a test fills with made-up members.</summary>
    private sealed class StandInSet(WatchedSet set, params Member[] members) : IWatchedSetSource
    {
        public string Name => $"stand-in {set}";

        public WatchedSet Set => set;

        public string Source => $"stand-in:{set}";

        public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

        public IReadOnlyList<Member> Members { get; set; } = members;

        public SetReading Read(DateTimeOffset at) => SetReading.Of(set, Members, Source, at, $"{Members.Count} made-up members.");
    }

    /// <summary>The composition's own store of the baseline, which does something first each time it is to approve.</summary>
    private sealed class FirstDoes(IBaselineRepository baselines, Func<Task> first) : IBaselineRepository
    {
        public Task<Result<MachineBaseline, Error>> GetAsync(CancellationToken cancellationToken) => baselines.GetAsync(cancellationToken);

        public async Task<Result<TResult, Error>> ApproveAsync<TResult>(
            Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
            CancellationToken cancellationToken)
        {
            await first();
            return await baselines.ApproveAsync(approve, cancellationToken);
        }
    }

    /// <summary>The macOS the test says this Mac runs: the one the stand-in was verified on.</summary>
    private sealed class StandInSystem : IRunningSystem
    {
        public Maybe<MacOSVersion> Version() => MacOSVersion.Create("27.0.1").Value;
    }
}
