using System.Diagnostics;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Cli;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Integration.Tests;

public sealed class PersistenceTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, 123, TimeSpan.Zero);

    private static (AccessToken Token, AccessTokenCredential Credential) NewToken(TimeSpan? lifetime = null)
    {
        var id = AccessTokenId.New(Now);
        var credential = AccessTokenCredential.Create(id);
        var token = AccessToken.Issue(
            id,
            AccessTokenName.Create("dashboard").Value,
            AccessPermissions.Observe | AccessPermissions.Control,
            credential.Secret.ComputeDigest(),
            Now,
            lifetime);
        return (token.Value, credential);
    }

    [Fact]
    public async Task Migrating_creates_the_schema_once_and_is_repeatable()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var first = await store.MigrateAsync();
        var second = await store.MigrateAsync();

        // The platform's tables, and then every other owner's: one door for the whole store.
        Assert.Equal(4, first.Count);
        Assert.EndsWith("_CreateAccessTokensAndAuditTrail", first[0], StringComparison.Ordinal);
        Assert.EndsWith("_CreateRecoveryPolicy", first[1], StringComparison.Ordinal);
        Assert.EndsWith("_CreateMachineBaseline", first[2], StringComparison.Ordinal);
        Assert.EndsWith("_BoundMachineBaselineTextsWhole", first[3], StringComparison.Ordinal);
        Assert.Empty(second);
    }

    private static async Task<List<string>> AskByHandAsync(string databasePath, string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={databasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;

        var rows = new List<string>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            rows.Add(string.Join('|', Enumerable.Range(0, reader.FieldCount).Select(column => reader.IsDBNull(column) ? "NULL" : reader.GetValue(column).ToString())));
        }

        return rows;
    }

    // Every table is keyed by the id of what it holds, and the model makes that id: a UUID of version 7, from
    // the clock it is handed. The store generates no key. A table that holds one row and no more is keyed by
    // a constant, because its row is the one there is and not one among many.
    [Fact]
    public async Task Every_table_is_keyed_by_an_id_the_model_makes_and_the_store_generates_no_key()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var before = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        var issued = (await store.RequestAsync(new IssueAccessToken("dashboard", AccessPermissions.Observe, null, new ActorDto(ActorKind.LocalOperator, null, "operator")))).Value;
        var after = DateTimeOffset.UtcNow;

        // Each table of SwitchBoard's own, with the one column that is its key. What the migrations keep of
        // themselves is the framework's, and is keyed by the migration's name.
        Assert.Equal(
            [
                "access_tokens|id|TEXT",
                "control_audit_chain_end|id|INTEGER",
                "control_audit_chain_start|id|INTEGER",
                "control_audit_entries|id|TEXT",
                "machine_baseline_member|id|TEXT",
                "machine_baseline_set|id|TEXT",
                "network_recovery_policy|id|INTEGER",
            ],
            await AskByHandAsync(
                store.DatabasePath,
                """
                SELECT tables.name, columns.name, columns.type FROM sqlite_master AS tables JOIN pragma_table_info(tables.name) AS columns
                WHERE tables.type = 'table' AND tables.name NOT LIKE '\_\_EF%' ESCAPE '\' AND columns.pk > 0 ORDER BY tables.name, columns.pk
                """));

        // The tables keyed by a number are the ones that hold one row, and each says so itself.
        foreach (var oneRow in new[] { "control_audit_chain_end", "control_audit_chain_start", "network_recovery_policy" })
        {
            Assert.Contains($"CONSTRAINT \"CK_{oneRow}_only_one\" CHECK (id = 1)", Assert.Single(await AskByHandAsync(store.DatabasePath, $"SELECT sql FROM sqlite_master WHERE name = '{oneRow}'")), StringComparison.Ordinal);
        }

        // The store is asked to generate nothing: no table has it number its rows, so it keeps no numbering
        // of its own, and the model the platform maps has no value that the store is to give.
        Assert.Empty(await AskByHandAsync(store.DatabasePath, "SELECT name FROM sqlite_master WHERE name = 'sqlite_sequence' OR sql LIKE '%AUTOINCREMENT%'"));
        await store.InScopeAsync<SwitchBoardDbContext>(database =>
        {
            Assert.All(
                database.Model.GetEntityTypes().SelectMany(entity => entity.GetProperties()),
                property => Assert.True(property.ValueGenerated == ValueGenerated.Never, $"{property.DeclaringType.DisplayName()}.{property.Name} is generated: {property.ValueGenerated}."));
            return Task.CompletedTask;
        });

        // What was just recorded is keyed by ids of version 7 that carry the instant the model was handed.
        var keys = await AskByHandAsync(store.DatabasePath, "SELECT id FROM access_tokens UNION ALL SELECT id FROM control_audit_entries");
        Assert.Equal(2, keys.Count);
        Assert.Contains(issued.Token.Id, keys.Select(Guid.Parse));
        Assert.All(keys.Select(Guid.Parse), key =>
        {
            Assert.Equal(7, key.Version);
            Assert.InRange(DateTimeOffset.FromUnixTimeMilliseconds(Convert.ToInt64(key.ToString("N")[..12], 16)), before, after);
        });
    }

    /// <summary>
    /// The store of the release before this one, as that release left it in the data directory: a file of
    /// another name, with tables of another shape, in which the store itself numbered the audit entries and
    /// no entry carried a link. Made-up tokens and entries, in the shape that release wrote them.
    /// </summary>
    private const string TheEarlierStore =
        """
        CREATE TABLE "__EFMigrationsHistory" ("MigrationId" TEXT NOT NULL CONSTRAINT "PK___EFMigrationsHistory" PRIMARY KEY, "ProductVersion" TEXT NOT NULL);
        INSERT INTO "__EFMigrationsHistory" VALUES ('20261010080004_InitialCreate', '10.0.12');
        CREATE TABLE "access_tokens" (
            "id" TEXT NOT NULL CONSTRAINT "PK_access_tokens" PRIMARY KEY, "name" TEXT NOT NULL, "permissions" INTEGER NOT NULL, "secret_digest" BLOB NOT NULL,
            "issued_at" INTEGER NOT NULL, "expires_at" INTEGER NULL, "revoked_at" INTEGER NULL, "last_used_at" INTEGER NULL);
        INSERT INTO "access_tokens" VALUES ('0192E000-0000-7000-8000-0000000000A1', 'dashboard', 3, randomblob(32), 1791619200123, NULL, NULL, 1791619260123);
        CREATE TABLE "control_audit_entries" (
            "sequence" INTEGER NOT NULL CONSTRAINT "PK_control_audit_entries" PRIMARY KEY AUTOINCREMENT, "occurred_at" INTEGER NOT NULL, "actor_kind" INTEGER NOT NULL,
            "actor_token_id" TEXT NULL, "actor_name" TEXT NOT NULL, "action" INTEGER NOT NULL, "target" TEXT NOT NULL, "previous_value" TEXT NULL,
            "requested_value" TEXT NULL, "outcome" INTEGER NOT NULL, "reason" TEXT NULL, "id" TEXT NOT NULL);
        CREATE UNIQUE INDEX "IX_control_audit_entries_id" ON "control_audit_entries" ("id");
        INSERT INTO "control_audit_entries" ("occurred_at", "actor_kind", "actor_name", "action", "target", "requested_value", "outcome", "id")
            VALUES (1791619200123, 2, 'operator', 3, 'dashboard', 'Observe, Control', 1, '0192F0C1-0000-7000-8000-000000000001');
        INSERT INTO "control_audit_entries" ("occurred_at", "actor_kind", "actor_token_id", "actor_name", "action", "target", "previous_value", "requested_value", "outcome", "id")
            VALUES (1791619260123, 1, '0192E000-0000-7000-8000-0000000000A1', 'dashboard', 1, 'Exit', 'tokyo', 'seattle', 1, '0192F0C1-0000-7000-8000-000000000002');
        """;

    // The store has a file of its own name, the second SwitchBoard has had. The store of the release before
    // was replaced and not migrated, so neither release opens the other's: this one makes its own beside the
    // earlier file, takes nothing from it, and leaves it byte for byte as it was. Removing the earlier file
    // is the installer's to do, and is not done here.
    [Fact]
    public async Task The_store_is_a_file_of_its_own_name_and_an_earlier_store_beside_it_is_left_as_it_is()
    {
        Assert.Equal("switchboard-2.db", SwitchBoardStorage.DatabaseFileName);

        await using var store = await TemporaryStore.CreateAsync(migrate: false);
        Directory.CreateDirectory(store.DataDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var earlier = Path.Combine(store.DataDirectory, "switchboard.db");
        await using (var connection = new SqliteConnection($"Data Source={earlier};Pooling=False"))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = TheEarlierStore;
            await command.ExecuteNonQueryAsync();
        }

        var asItWasLeft = await File.ReadAllBytesAsync(earlier);
        var lastWritten = File.GetLastWriteTimeUtc(earlier);

        // Everything a program of this release does to its store: it is brought up to date, by the composition
        // and by the command, written to, read, trimmed, and verified.
        await store.MigrateAsync();
        using var said = new StringWriter();
        Assert.Equal(0, await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "platform", "access", "token", "issue", "--name", "script", "--permission", "Observe"], said, said));
        Assert.Equal(0, await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, "platform", "audit", "verify"], said, said));
        var tokens = (await store.RequestAsync(new ListAccessTokens())).Value;
        var trail = (await store.RequestAsync(new GetRecentControlAudit(50))).Value;
        await store.InScopeAsync<IControlAuditRepository>(repository => repository.TrimAsync(AuditRetention.Default, DateTimeOffset.UtcNow.AddYears(2), CancellationToken.None));

        // Its own file is there, and holds what this release recorded and nothing of the earlier one.
        Assert.Equal(Path.Combine(store.DataDirectory, "switchboard-2.db"), store.DatabasePath);
        Assert.True(File.Exists(store.DatabasePath));
        Assert.Equal("script", Assert.Single(tokens).Name);
        Assert.Equal((ControlActionKind.IssueAccessToken, 0L), (Assert.Single(trail.Entries).Action, trail.Dropped));

        // The earlier file is as it was left, and nothing was put beside it for it: no journal, no copy.
        Assert.Equal(asItWasLeft, await File.ReadAllBytesAsync(earlier));
        Assert.Equal(lastWritten, File.GetLastWriteTimeUtc(earlier));
        Assert.All(
            Directory.EnumerateFiles(store.DataDirectory).Select(file => Path.GetFileName(file)!),
            file => Assert.Contains(file, new[] { "switchboard.db", "switchboard-2.db", "switchboard-2.db-wal", "switchboard-2.db-shm" }));
    }

    private const string LockLeftBehind =
        """
        CREATE TABLE IF NOT EXISTS "__EFMigrationsLock" ("Id" INTEGER NOT NULL CONSTRAINT "PK___EFMigrationsLock" PRIMARY KEY, "Timestamp" TEXT NOT NULL);
        INSERT OR REPLACE INTO "__EFMigrationsLock" ("Id", "Timestamp") VALUES (1, 'left by a program that was stopped');
        """;

    private static async Task ExecuteByHandAsync(TemporaryStore store, string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }

    // Applying migrations takes a lock in the store, and a program that is stopped while it holds the lock
    // leaves it behind. Every command brings the store up to date before it does anything, so the lock is
    // taken only when there is something to apply: a store that is up to date starts whatever was left in it.
    [Fact]
    public async Task A_store_that_is_up_to_date_starts_even_with_a_migration_lock_left_behind()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await ExecuteByHandAsync(store, LockLeftBehind);

        var waited = Stopwatch.StartNew();
        var applied = await store.MigrateAsync();

        Assert.Empty(applied);
        Assert.True(waited.Elapsed < TimeSpan.FromSeconds(5), $"It took {waited.Elapsed}.");
        Assert.Empty((await store.RequestAsync(new ListAccessTokens())).Value);
    }

    // With something to apply and the lock left behind, it does not wait for ever without a word: it gives up,
    // says which table holds the mark and what to do, and leaves what it made as the owner's alone.
    [Fact]
    public async Task With_something_to_apply_a_lock_left_behind_is_given_up_on_in_words()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await ExecuteByHandAsync(store, "DROP TABLE network_recovery_policy; DROP TABLE __EFMigrationsHistory_Network;");
        await ExecuteByHandAsync(store, LockLeftBehind);

        var waited = Stopwatch.StartNew();
        var givenUp = await Assert.ThrowsAsync<TimeoutException>(() => store.InScopeAsync<IServiceProvider, IReadOnlyList<string>>(services =>
            new DatabaseMigrator(
                services.GetRequiredService<SwitchBoardDbContext>(),
                services.GetRequiredService<SwitchBoardStorage>(),
                services.GetServices<IStoreMigration>())
            {
                GivenUpAfter = TimeSpan.FromSeconds(2),
            }.MigrateAsync(CancellationToken.None)));

        Assert.InRange(waited.Elapsed, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(20));
        Assert.Contains(DatabaseMigrator.LockTable, givenUp.Message, StringComparison.Ordinal);
        Assert.Contains(store.DatabasePath, givenUp.Message, StringComparison.Ordinal);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.DatabasePath));

        // The mark removed, as the message says to, everything starts again and the table is made.
        await ExecuteByHandAsync(store, "DELETE FROM \"__EFMigrationsLock\"");
        Assert.EndsWith("_CreateRecoveryPolicy", Assert.Single(await store.MigrateAsync()), StringComparison.Ordinal);
    }

    // A caller that goes away is a caller that went away, and not a store that could not be brought up to date.
    [Fact]
    public async Task A_caller_that_goes_away_while_the_store_is_brought_up_to_date_is_not_a_timeout()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await ExecuteByHandAsync(store, "DROP TABLE network_recovery_policy; DROP TABLE __EFMigrationsHistory_Network;");
        await ExecuteByHandAsync(store, LockLeftBehind);
        using var caller = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.InScopeAsync<DatabaseMigrator, IReadOnlyList<string>>(migrator => migrator.MigrateAsync(caller.Token)));
    }

    [Fact]
    public async Task The_store_creates_its_directory_and_files_owner_only()
    {
        await using var store = await TemporaryStore.CreateAsync();
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
            File.GetUnixFileMode(store.DataDirectory));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.DatabasePath));
    }

    [Fact]
    public async Task A_directory_that_was_opened_up_is_closed_again_on_the_next_start()
    {
        await using var store = await TemporaryStore.CreateAsync();
        File.SetUnixFileMode(store.DataDirectory, (UnixFileMode)0b111_101_101);
        File.SetUnixFileMode(store.DatabasePath, (UnixFileMode)0b110_100_100);

        await store.MigrateAsync();

        Assert.Equal((UnixFileMode)0b111_000_000, File.GetUnixFileMode(store.DataDirectory));
        Assert.Equal((UnixFileMode)0b110_000_000, File.GetUnixFileMode(store.DatabasePath));
    }

    [Fact]
    public async Task An_access_token_round_trips_with_every_field()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken(TimeSpan.FromDays(90));
        token.RecordUse(Now.AddMinutes(7));

        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));
        var found = await store.InScopeAsync<IAccessTokenRepository, Maybe<AccessToken>>(
            repository => repository.FindAsync(token.Id, CancellationToken.None));

        Assert.True(found.HasValue);
        var loaded = found.Value;
        Assert.NotSame(token, loaded);
        Assert.Equal(token.Id, loaded.Id);
        Assert.Equal(AccessTokenName.Create("dashboard").Value, loaded.Name);
        Assert.Equal(AccessPermissions.Observe | AccessPermissions.Control, loaded.Permissions);
        Assert.Equal(Now, loaded.IssuedAt);
        Assert.Equal(Now.AddDays(90), loaded.ExpiresAt);
        Assert.Equal(Now.AddMinutes(7), loaded.LastUsedAt);
        Assert.Null(loaded.RevokedAt);
        Assert.True(loaded.Authenticates(credential.Secret, Now));
    }

    [Fact]
    public async Task A_revocation_is_persisted()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken();
        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));

        await store.InScopeAsync<IAccessTokenRepository>(async repository =>
        {
            var found = (await repository.FindAsync(token.Id, CancellationToken.None)).Value;
            Assert.True(found.Revoke(Now.AddHours(1)).HasValue);
            await repository.UpdateAsync(found, CancellationToken.None);
        });

        var list = await store.InScopeAsync<IAccessTokenRepository, IReadOnlyList<AccessToken>>(
            repository => repository.GetListAsync(CancellationToken.None));
        var loaded = Assert.Single(list);
        Assert.Equal(Now.AddHours(1), loaded.RevokedAt);
        Assert.False(loaded.Authenticates(credential.Secret, Now.AddHours(2)));
    }

    [Fact]
    public async Task A_token_that_was_never_stored_is_absent_rather_than_null()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var found = await store.InScopeAsync<IAccessTokenRepository, Maybe<AccessToken>>(
            repository => repository.FindAsync(AccessTokenId.New(Now), CancellationToken.None));

        Assert.True(found.HasNoValue);
    }

    // SECURITY INVARIANT: reading the database must never yield a usable token.
    [Fact]
    public async Task The_database_holds_a_digest_and_never_the_secret()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (token, credential) = NewToken();
        await store.InScopeAsync<IAccessTokenRepository>(repository => repository.AddAsync(token, CancellationToken.None));
        StorePools.CloseFor(store.DatabasePath);

        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath};Mode=ReadOnly");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT secret_digest FROM access_tokens";
        var stored = (byte[])(await command.ExecuteScalarAsync())!;

        Assert.Equal(credential.Secret.ComputeDigest().ToArray(), stored);

        var secret = credential.Reveal()[36..];
        var secretBytes = System.Buffers.Text.Base64Url.DecodeFromChars(secret);
        foreach (var file in Directory.EnumerateFiles(store.DataDirectory))
        {
            var content = await File.ReadAllBytesAsync(file);
            Assert.Equal(-1, content.AsSpan().IndexOf(secretBytes));
            Assert.Equal(-1, content.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes(secret)));
        }
    }

    [Fact]
    public async Task Audit_entries_come_back_in_append_order_newest_first_even_within_one_instant()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var actor = Actor.ForAccessToken(AccessTokenId.New(Now), "dashboard").Value;

        // Every entry shares one instant, so only the store's own sequence can order them.
        for (var index = 1; index <= 25; index++)
        {
            var action = new ControlAction(ControlActionKind.SelectProxy, "Exit", $"proxy-{index}").WithPreviousValue($"proxy-{index - 1}");
            var entry = ControlAuditEntry.Record(ControlAuditEntryId.New(Now), Now, actor, action, ControlOutcome.Succeeded, null);
            await store.InScopeAsync<IControlAuditRepository>(repository => repository.AppendAsync(entry, CancellationToken.None));
        }

        var recent = await store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(
            repository => repository.GetRecentAsync(10, CancellationToken.None));

        Assert.Equal(Enumerable.Range(16, 10).Reverse().Select(index => $"proxy-{index}"), recent.Select(entry => entry.RequestedValue));
        Assert.Equal(actor.TokenId, recent[0].ActorTokenId);
        Assert.Equal(ActorKind.AccessToken, recent[0].ActorKind);
        Assert.Equal("proxy-24", recent[0].PreviousValue);
        Assert.Equal(Now, recent[0].OccurredAt);
    }

    [Fact]
    public async Task A_local_operator_entry_round_trips_without_a_token()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var action = new ControlAction(ControlActionKind.RevokeAccessToken, "0192", null);
        var entry = ControlAuditEntry.Record(
            ControlAuditEntryId.New(Now), Now, Actor.ForLocalOperator("operator").Value, action, ControlOutcome.Rejected, "not found");

        await store.InScopeAsync<IControlAuditRepository>(repository => repository.AppendAsync(entry, CancellationToken.None));
        var loaded = Assert.Single(await store.InScopeAsync<IControlAuditRepository, IReadOnlyList<ControlAuditEntry>>(
            repository => repository.GetRecentAsync(5, CancellationToken.None)));

        Assert.Equal(entry.Id, loaded.Id);
        Assert.Equal(ActorKind.LocalOperator, loaded.ActorKind);
        Assert.Null(loaded.ActorTokenId);
        Assert.Equal(ControlOutcome.Rejected, loaded.Outcome);
        Assert.Equal("not found", loaded.Reason);
        Assert.Null(loaded.RequestedValue);
    }
}
