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
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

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

    private Task<TemporaryStore> StoreAsync(bool migrate = true) => TemporaryStore.CreateAsync(migrate, services =>
    {
        services.RemoveAll<IRunningSystem>();
        services.AddSingleton<IRunningSystem>(new StandInSystem());
        services.AddSingleton<IWatchedSetSource>(_launchItems);
    });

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
        var machines = await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory_Machine", reader => reader.GetString(0));

        Assert.Contains("machine_baseline_set", tables);
        Assert.Contains("machine_baseline_member", tables);
        Assert.Contains("network_recovery_policy", tables);
        Assert.EndsWith("_CreateMachineBaseline", Assert.Single(machines), StringComparison.Ordinal);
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
        await using var store = await StoreAsync();
        await store.RequestAsync(new IssueAccessToken("kept", AccessPermissions.Observe, null, Operator));
        await WriteByHandAsync(store, "DROP TABLE machine_baseline_member; DROP TABLE machine_baseline_set; DROP TABLE __EFMigrationsHistory_Machine");

        var applied = await store.MigrateAsync();

        Assert.EndsWith("_CreateMachineBaseline", Assert.Single(applied), StringComparison.Ordinal);
        Assert.Null((await ShownAsync(store)).ApprovedAt);
        Assert.Equal("kept", Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value).Name);
        Assert.Empty(await store.MigrateAsync());
    }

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

    // SECURITY INVARIANT: where the module's tables are not there, the baseline cannot be read: reading fails,
    // and is never answered with some baseline, or with none.
    [Fact]
    public async Task Where_the_modules_tables_are_not_there_the_baseline_cannot_be_read()
    {
        await using var store = await StoreAsync();
        await WriteByHandAsync(store, "DROP TABLE machine_baseline_member; DROP TABLE machine_baseline_set");

        await Assert.ThrowsAsync<SqliteException>(() => BaselineAsync(store));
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
            await between.Written.WaitAsync(TimeSpan.FromSeconds(60));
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
    /// to be read: after its sets were. It waits for that write as long as one takes where nothing holds the store,
    /// and then lets the read go on, whether the write is done or still waiting for the store.
    /// </summary>
    private sealed class BetweenTheReads : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>, IDisposable
    {
        private readonly string _databasePath;
        private readonly Func<Task> _write;
        private readonly IDisposable _listening;
        private readonly List<IDisposable> _subscriptions = [];
        private readonly TaskCompletionSource<Task> _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _done;

        public BetweenTheReads(string databasePath, Func<Task> write)
        {
            _databasePath = Path.GetFullPath(databasePath);
            _write = write;
            _listening = DiagnosticListener.AllListeners.Subscribe(this);
        }

        /// <summary>The write, from when it was started to its end.</summary>
        public Task Written => _started.Task.Unwrap();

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
                ((IAsyncResult)writing).AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(2));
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

    /// <summary>The macOS the test says this Mac runs: the one the stand-in was verified on.</summary>
    private sealed class StandInSystem : IRunningSystem
    {
        public Maybe<MacOSVersion> Version() => MacOSVersion.Create("27.0.1").Value;
    }
}
