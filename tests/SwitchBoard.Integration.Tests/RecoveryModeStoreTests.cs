using Microsoft.Data.Sqlite;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The recovery mode on a real store: the network module's own table in the one database, migrated with the
/// platform's, written by one statement, and read as input.
/// </summary>
public sealed class RecoveryModeStoreTests
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, null, "test-operator");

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

    // Written as someone with the file in their hands would write it: around the command and the audit trail.
    private static async Task<int> WriteByHandAsync(TemporaryStore store, string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return await command.ExecuteNonQueryAsync();
    }

    private static Task<List<(long Id, long Mode, long? ChangedAt)>> RowsAsync(TemporaryStore store) => QueryAsync(
        store,
        "SELECT id, mode, changed_at FROM network_recovery_policy ORDER BY id",
        reader => (reader.GetInt64(0), reader.GetInt64(1), reader.IsDBNull(2) ? (long?)null : reader.GetInt64(2)));

    // ---- whose tables --------------------------------------------------------------------------------------------

    [Fact]
    public async Task Each_owner_has_its_own_tables_and_its_own_record_of_migrations_in_the_one_database()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var tables = await QueryAsync(store, "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name", reader => reader.GetString(0));
        var platforms = await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory ORDER BY MigrationId", reader => reader.GetString(0));
        var networks = await QueryAsync(store, "SELECT MigrationId FROM __EFMigrationsHistory_Network", reader => reader.GetString(0));

        Assert.Contains("network_recovery_policy", tables);
        Assert.Contains("access_tokens", tables);
        Assert.Collection(
            platforms,
            migration => Assert.EndsWith("_CreateAccessTokensAndAuditTrail", migration, StringComparison.Ordinal),
            migration => Assert.EndsWith("_AddOperationAuditCorrelation", migration, StringComparison.Ordinal));
        Assert.EndsWith("_CreateRecoveryPolicy", Assert.Single(networks), StringComparison.Ordinal);
        Assert.Equal(
            ["changed_at", "id", "mode"],
            (await QueryAsync(store, "SELECT name FROM pragma_table_info('network_recovery_policy')", reader => reader.GetString(0))).Order());
    }

    // A store can hold the platform's tables and not yet a module's: a release that gives a module tables of
    // its own meets stores that were made before it. The next program that starts on such a store brings the
    // module's table without touching the rest.
    [Fact]
    public async Task A_store_that_holds_only_the_platforms_tables_gains_the_modules_and_keeps_what_it_held()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new IssueAccessToken("kept", AccessPermissions.Observe, null, Operator));
        await WriteByHandAsync(store, "DROP TABLE network_recovery_policy");
        await WriteByHandAsync(store, "DROP TABLE __EFMigrationsHistory_Network");

        var applied = await store.MigrateAsync();

        Assert.EndsWith("_CreateRecoveryPolicy", Assert.Single(applied), StringComparison.Ordinal);
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), (await store.RequestAsync(new GetRecoveryMode())).Value);
        Assert.Equal("kept", Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value).Name);
        Assert.Empty(await store.MigrateAsync());
    }

    // SECURITY INVARIANT: a mode that cannot be read is off. Where the store was never brought up to date, as
    // when a daemon is told not to do it at start, there is no table to read: reading fails, and is never
    // answered with some mode.
    [Fact]
    public async Task Where_the_modules_table_is_not_there_the_mode_cannot_be_read()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await WriteByHandAsync(store, "DROP TABLE network_recovery_policy");

        await Assert.ThrowsAsync<SqliteException>(() => store.InScopeAsync<IRecoveryPolicyRepository, RecoveryPolicy>(policies => policies.GetAsync(CancellationToken.None)));
    }

    // SECURITY INVARIANT: nothing is asked by being installed. A store that was only brought up to date holds
    // no policy at all, and where there is none the mode is off.
    [Fact]
    public async Task A_store_that_was_just_created_holds_no_policy_and_the_mode_reads_as_off()
    {
        await using var store = await TemporaryStore.CreateAsync();

        Assert.Empty(await RowsAsync(store));
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), (await store.RequestAsync(new GetRecoveryMode())).Value);
        Assert.Empty(await RowsAsync(store));
    }

    // ---- set and read --------------------------------------------------------------------------------------------

    // The command and the daemon do not talk to each other. Both run the same module on the same store: what
    // one sets, the other reads.
    [Fact]
    public async Task What_one_program_sets_another_reads()
    {
        await using var command = await TemporaryStore.CreateAsync();
        await using var daemon = await TemporaryStore.OpenAsync(command.DataDirectory);

        var set = await command.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        var read = await daemon.RequestAsync(new GetRecoveryMode());
        var asTheMonitorReadsIt = await daemon.InScopeAsync<IRecoveryPolicyRepository, RecoveryPolicy>(policies => policies.GetAsync(CancellationToken.None));

        Assert.Equal(RecoveryMode.Watch, set.Value.Mode);
        Assert.Equal(set.Value, read.Value);
        Assert.Equal(RecoveryMode.Watch, asTheMonitorReadsIt.Effective);

        var row = Assert.Single(await RowsAsync(command));
        Assert.Equal((1L, 1L), (row.Id, row.Mode));
        Assert.Equal(set.Value.ChangedAt!.Value.ToUnixTimeMilliseconds(), row.ChangedAt);
    }

    [Fact]
    public async Task Every_setting_is_in_the_audit_trail_with_what_it_was_before()
    {
        await using var store = await TemporaryStore.CreateAsync();

        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Off, Operator));
        var refused = await store.RequestAsync(new SetRecoveryMode((RecoveryMode)7, Operator));

        Assert.True(refused.IsFailure);
        var audit = (await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries;
        Assert.All(audit, entry => Assert.Equal(ControlActionKind.SetRecoveryMode, entry.Action));
        Assert.All(audit, entry => Assert.Equal("recovery mode", entry.Target));
        Assert.Equal(
            [("Off", "7", ControlOutcome.Rejected), ("Watch", "Off", ControlOutcome.Succeeded), ("Watch", "Watch", ControlOutcome.Succeeded), ("Off", "Watch", ControlOutcome.Succeeded)],
            audit.Select(entry => (entry.PreviousValue!, entry.RequestedValue!, entry.Outcome)));
        Assert.Equal(RecoveryMode.Off, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
    }

    // ---- one row -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task There_is_one_row_however_often_the_mode_is_set_and_the_store_refuses_a_second()
    {
        await using var store = await TemporaryStore.CreateAsync();
        foreach (var mode in new[] { RecoveryMode.Watch, RecoveryMode.Off, RecoveryMode.Watch })
        {
            await store.RequestAsync(new SetRecoveryMode(mode, Operator));
        }

        Assert.Single(await RowsAsync(store));

        var refused = await Assert.ThrowsAsync<SqliteException>(() => WriteByHandAsync(store, "INSERT INTO network_recovery_policy (id, mode) VALUES (2, 1)"));
        Assert.Contains("CHECK", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(await RowsAsync(store));
    }

    // Two programs write this row, and can do it at the same moment, each finding no row yet. Neither finds the
    // other's in its way.
    [Fact]
    public async Task Two_programs_setting_it_for_the_first_time_at_once_both_succeed_and_leave_one_row()
    {
        await using var command = await TemporaryStore.CreateAsync();
        await using var daemon = await TemporaryStore.OpenAsync(command.DataDirectory);

        var both = await Task.WhenAll(
            Task.Run(() => command.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator))),
            Task.Run(() => daemon.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator))));

        Assert.All(both, set => Assert.True(set.IsSuccess));
        Assert.Equal(1L, Assert.Single(await RowsAsync(command)).Mode);
    }

    // ---- what is stored is input ---------------------------------------------------------------------------------

    // SECURITY INVARIANT: whoever can write the file can put any number where the mode is. A number that is no
    // mode reads as off, and setting a mode puts that mode where the number was, even when the mode is off.
    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(-1)]
    public async Task A_number_written_by_hand_that_is_no_mode_reads_as_off_and_is_replaced_when_a_mode_is_set(int written)
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        Assert.Equal(1, await WriteByHandAsync(store, $"UPDATE network_recovery_policy SET mode = {written}"));

        Assert.Equal(RecoveryMode.Off, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
        var asTheMonitorReadsIt = await store.InScopeAsync<IRecoveryPolicyRepository, RecoveryPolicy>(policies => policies.GetAsync(CancellationToken.None));
        Assert.Equal(RecoveryMode.Off, asTheMonitorReadsIt.Effective);

        var set = await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Off, Operator));

        Assert.True(set.IsSuccess);
        Assert.Equal(0L, Assert.Single(await RowsAsync(store)).Mode);
    }

    // A column of this store takes whatever it is given, text and fractions and bytes as well, unless the table
    // says otherwise. This one says otherwise: where the mode is there is a whole number that fits, and where
    // the instant is there is a date, or nothing.
    [Theory]
    [InlineData("mode = 'Watch'")]
    [InlineData("mode = '1x'")]
    [InlineData("mode = ''")]
    [InlineData("mode = x'31'")]
    [InlineData("mode = 1.5")]
    [InlineData("mode = 4294967297")]
    [InlineData("mode = -4294967297")]
    [InlineData("changed_at = 'yesterday'")]
    [InlineData("changed_at = 1.5")]
    [InlineData("changed_at = 9223372036854775807")]
    [InlineData("changed_at = -9223372036854775807")]
    [InlineData("id = 2")]
    public async Task The_table_refuses_what_is_not_a_policy(string written)
    {
        await using var store = await TemporaryStore.CreateAsync();
        var set = await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));

        var refused = await Assert.ThrowsAsync<SqliteException>(() => WriteByHandAsync(store, $"UPDATE network_recovery_policy SET {written}"));

        Assert.Contains("CHECK", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(set.Value, (await store.RequestAsync(new GetRecoveryMode())).Value);
    }

    [Fact]
    public void The_instants_the_table_takes_are_the_ones_a_date_can_hold()
    {
        Assert.Equal(-62135596800000, DateTimeOffset.MinValue.ToUnixTimeMilliseconds());
        Assert.Equal(253402300799999, DateTimeOffset.MaxValue.ToUnixTimeMilliseconds());
    }

    // SECURITY INVARIANT: what is stored is input, and the table's own checks can be written around by whoever
    // has the file. Whatever is then where the mode is, the policy can still be read, is acted on as off, is
    // never rounded or converted into a mode it does not say, and is put right by setting a mode like anything
    // else. Each of these, read carelessly, is Watch or cannot be read at all.
    [Theory]
    [InlineData("'Watch'")]
    [InlineData("'1x'")]
    [InlineData("''")]
    [InlineData("x'31'")]
    [InlineData("x'01'")]
    [InlineData("1.5")]
    [InlineData("1.0000001")]
    [InlineData("4294967297")]
    [InlineData("9223372036854775807")]
    public async Task What_was_written_around_the_tables_checks_and_is_no_mode_reads_as_off_and_is_replaced_when_a_mode_is_set(string written)
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        Assert.Equal(1, await WriteByHandAsync(store, $"PRAGMA ignore_check_constraints = ON; UPDATE network_recovery_policy SET mode = {written}"));

        Assert.Equal(RecoveryMode.Off, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
        var asTheMonitorReadsIt = await store.InScopeAsync<IRecoveryPolicyRepository, RecoveryPolicy>(policies => policies.GetAsync(CancellationToken.None));
        Assert.Equal(RecoveryMode.Off, asTheMonitorReadsIt.Effective);

        var set = await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Off, Operator));

        Assert.Equal(RecoveryMode.Off, set.Value.Mode);
        var row = Assert.Single(await QueryAsync(store, "SELECT typeof(mode), mode FROM network_recovery_policy", reader => (reader.GetString(0), reader.GetInt64(1))));
        Assert.Equal(("integer", 0L), row);
    }

    // The same for when it was changed: an instant no date can hold does not make the policy unreadable. The
    // mode is read all the same, and the instant is nothing until the mode is next changed.
    [Theory]
    [InlineData("9223372036854775807")]
    [InlineData("-9223372036854775807")]
    [InlineData("'yesterday'")]
    [InlineData("1.5")]
    public async Task An_instant_written_around_the_tables_checks_does_not_make_the_policy_unreadable(string written)
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));
        Assert.Equal(1, await WriteByHandAsync(store, $"PRAGMA ignore_check_constraints = ON; UPDATE network_recovery_policy SET changed_at = {written}"));

        Assert.Equal(new RecoveryModeDto(RecoveryMode.Watch, null), (await store.RequestAsync(new GetRecoveryMode())).Value);

        var set = await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Off, Operator));

        Assert.Equal(RecoveryMode.Off, set.Value.Mode);
        Assert.NotNull(set.Value.ChangedAt);
        Assert.Equal(set.Value, (await store.RequestAsync(new GetRecoveryMode())).Value);
    }

    // ---- one step ------------------------------------------------------------------------------------------------

    // The command and the daemon both set the mode, and can do it at the same moment. Reading, deciding, and
    // writing are one step under the store's write lock: whoever comes second reads what the first wrote, and
    // does not decide from a policy that is no longer there. Here the first is a hand that holds the store.
    [Fact]
    public async Task Setting_the_mode_waits_for_whoever_is_changing_it_and_then_decides_from_what_they_left()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));

        await using var hand = new SqliteConnection($"Data Source={store.DatabasePath}");
        await hand.OpenAsync();
        await ExecuteAsync(hand, "BEGIN IMMEDIATE");
        await ExecuteAsync(hand, "UPDATE network_recovery_policy SET mode = 0, changed_at = 1000");

        // Asked for while the other change is not finished. Read at this moment, the mode is still Watch, and
        // setting Watch would be taken for nothing to do.
        var setting = Task.Run(() => store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator)));
        await Task.Delay(TimeSpan.FromMilliseconds(400));
        Assert.False(setting.IsCompleted);

        await ExecuteAsync(hand, "COMMIT");
        var set = await setting.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(RecoveryMode.Watch, set.Value.Mode);
        Assert.True(set.Value.ChangedAt > DateTimeOffset.FromUnixTimeMilliseconds(1000));
        Assert.Equal(set.Value, (await store.RequestAsync(new GetRecoveryMode())).Value);
        var entry = (await store.RequestAsync(new GetRecentControlAudit(1))).Value.Entries[0];
        Assert.Equal(("Off", "Watch", ControlOutcome.Succeeded), (entry.PreviousValue, entry.RequestedValue, entry.Outcome));
    }

    // A store that someone holds for longer than a statement waits is not waited for without end: the step
    // fails, in about the five seconds a statement of this module waits, and nothing is changed. That is
    // shorter than the monitor waits for a reading of the mode, so a reading ends by itself first.
    [Fact]
    public async Task A_store_that_stays_held_fails_the_change_after_a_bounded_wait_and_changes_nothing()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));

        await using var hand = new SqliteConnection($"Data Source={store.DatabasePath}");
        await hand.OpenAsync();
        await ExecuteAsync(hand, "BEGIN IMMEDIATE");

        var waited = System.Diagnostics.Stopwatch.StartNew();
        var decided = false;
        await Assert.ThrowsAsync<SqliteException>(() => store.InScopeAsync<IRecoveryPolicyRepository, CSharpFunctionalExtensions.Result<RecoveryModeChange, SwitchBoard.Kernel.Results.Error>>(
            policies => policies.ChangeAsync(
                policy =>
                {
                    decided = true;
                    return policy.Set(RecoveryMode.Off, DateTimeOffset.UnixEpoch);
                },
                CancellationToken.None)));

        Assert.InRange(waited.Elapsed, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(9));
        Assert.False(decided, "The change was decided before the store was this step's to change.");
        await ExecuteAsync(hand, "ROLLBACK");
        Assert.Equal(RecoveryMode.Watch, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
    }

    private static async Task ExecuteAsync(SqliteConnection connection, string sql)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    // The store itself refuses a policy with no mode at all.
    [Fact]
    public async Task The_store_refuses_a_policy_with_no_mode()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await store.RequestAsync(new SetRecoveryMode(RecoveryMode.Watch, Operator));

        await Assert.ThrowsAsync<SqliteException>(() => WriteByHandAsync(store, "UPDATE network_recovery_policy SET mode = NULL"));

        Assert.Equal(RecoveryMode.Watch, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
    }
}
