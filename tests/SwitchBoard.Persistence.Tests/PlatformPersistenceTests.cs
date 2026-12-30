using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Domain.Preferences;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using static SwitchBoard.Persistence.Tests.TestStore;

namespace SwitchBoard.Persistence.Tests;

public sealed class PlatformPersistenceTests
{
    [Fact]
    public async Task MigratingAgainPreservesAllThreeOwnersAndRepairsPermissions()
    {
        using var store = await TestStore.CreateAsync();
        var path = store.Location.StoreFilePath;
        var directory = Path.GetDirectoryName(path)!;
        const UnixFileMode fileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        const UnixFileMode directoryMode = fileMode | UnixFileMode.UserExecute;
        Assert.Equal(directoryMode, File.GetUnixFileMode(directory));
        Assert.Equal(fileMode, File.GetUnixFileMode(path));

        File.SetUnixFileMode(directory, directoryMode | UnixFileMode.GroupExecute);
        File.SetUnixFileMode(path, fileMode | UnixFileMode.GroupRead);
        store.Clock.Advance(TimeSpan.FromDays(1));
        Succeeded(await store.Migrator.MigrateAsync());

        Assert.Equal(directoryMode, File.GetUnixFileMode(directory));
        Assert.Equal(fileMode, File.GetUnixFileMode(path));
        Assert.Equal("Machine,Network,Platform", store.Text("""
            SELECT group_concat(owner_name, ',' ORDER BY owner_name)
            FROM (SELECT DISTINCT owner_name FROM schema_migrations)
            """));
        Assert.Equal(3, store.Scalar("""
            SELECT count(*) FROM schema_migrations
            WHERE version = 1 AND applied_at_utc = '2026-05-01T12:34:56.0000000Z'
            """));
        Assert.Equal(1, store.Scalar("""
            SELECT count(*) FROM schema_migrations
            WHERE owner_name = 'Platform' AND version = 2 AND applied_at_utc = '2026-05-01T12:34:56.0000000Z'
            """));
        Assert.Equal(4, store.Scalar("""
            SELECT count(*) FROM sqlite_schema WHERE type = 'table'
            AND name IN ('access_tokens', 'platform_preferences', 'cfg_engine_settings', 'machine_baseline_sets')
            """));
    }

    [Fact]
    public async Task ConnectionsUseWalAndForeignKeysAndTablesRejectWrongStorageTypes()
    {
        using var store = await TestStore.CreateAsync();
        var rawVersion = store.Text("SELECT sqlite_version()");
        Assert.True(Version.TryParse(rawVersion, out var sqliteVersion) && sqliteVersion >= new Version(3, 44, 0),
            $"Expected system libsqlite3 >= 3.44.0 (STRICT tables and ordered group_concat), got '{rawVersion}'.");
        Assert.Equal("wal", store.Text("PRAGMA journal_mode"));
        Assert.Equal(1, store.Scalar("PRAGMA foreign_keys"));
        Assert.Equal(0, store.Scalar("""
            SELECT count(*) FROM pragma_table_list
            WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%' AND strict = 0
            """));
        var error = Assert.Throws<StoreException>(() =>
            store.Execute("UPDATE schema_migrations SET applied_at_utc = x'01'"));
        Assert.IsType<ConflictError>(error.Error);
    }

    [Fact]
    public async Task TransitionsRefuseOffsetWritesAndAmbiguousStoredTimes()
    {
        using var store = await TestStore.CreateAsync();
        var transitions = new SqliteFsmTransitionStore(store.Location, store.Clock);
        var record = Transition("engine", store.Now.AddTicks(1234567));
        var offset = record.AtUtc.ToOffset(TimeSpan.FromHours(8));
        Assert.IsType<InvalidValueError>((await transitions.RecordAsync(record with { AtUtc = offset })).Error);
        Assert.Empty((await transitions.QueryRecentAsync()).Value);

        Succeeded(await transitions.RecordAsync(record));
        Assert.Equal("2026-05-01T12:34:56.1234567Z", store.Text("SELECT at_utc FROM fsm_transitions"));
        store.Execute("UPDATE fsm_transitions SET at_utc = '2026-05-01T12:34:56.1234567'");
        Assert.IsType<InvalidValueError>((await transitions.QueryRecentAsync()).Error);
    }

    [Fact]
    public async Task TokensRoundTripInIssueOrderAndStaleSavesCannotUndoRevocation()
    {
        using var store = await TestStore.CreateAsync();
        var tokens = new SqliteAccessTokenRepository(store.Location, store.Clock);
        var first = Issue(store, 1, store.Now.AddDays(1));
        Assert.Null((await tokens.FindByIdAsync(first.Id)).Value);
        Succeeded(await tokens.SaveAsync(first));
        store.Clock.Advance(TimeSpan.FromSeconds(1));
        var second = Issue(store, 2);
        Succeeded(await tokens.SaveAsync(second));

        var byHash = (await tokens.FindByHashAsync(first.TokenHash)).Value;
        Assert.NotNull(byHash);
        Assert.Equivalent(first, byHash, strict: true);
        Assert.Equal([first.Id, second.Id], (await tokens.ListAsync()).Value.Select(t => t.Id));
        Assert.Equal(2, (await tokens.CountActiveAsync(store.Now)).Value);
        Assert.True(first.Revoke(store.Clock).IsSuccess);
        Succeeded(await tokens.SaveAsync(first));
        Assert.IsType<ConflictError>((await tokens.SaveAsync(byHash)).Error);
        Assert.Equivalent(first, (await tokens.FindByIdAsync(first.Id)).Value, strict: true);
        Assert.Equal(1, (await tokens.CountActiveAsync(store.Now)).Value);
    }

    [Fact]
    public async Task ActiveTokenCapRefusesInsertionUntilRevocationReleasesASlot()
    {
        using var store = await TestStore.CreateAsync();
        var tokens = new SqliteAccessTokenRepository(store.Location, store.Clock);
        var first = Issue(store, 0);
        Succeeded(await tokens.SaveAsync(first));
        for (var index = 1; index < AccessLimits.MaxActiveTokens; index++)
        {
            Succeeded(await tokens.SaveAsync(Issue(store, index)));
        }

        var extra = Issue(store, AccessLimits.MaxActiveTokens);
        Assert.IsType<BusinessRuleError>((await tokens.SaveAsync(extra)).Error);
        Assert.Null((await tokens.FindByHashAsync(extra.TokenHash)).Value);
        Assert.Equal(AccessLimits.MaxActiveTokens, (await tokens.CountActiveAsync(store.Now)).Value);
        Assert.True(first.Revoke(store.Clock).IsSuccess);
        Succeeded(await tokens.SaveAsync(first));
        Succeeded(await tokens.SaveAsync(extra));
        Assert.Equal(AccessLimits.MaxActiveTokens, (await tokens.CountActiveAsync(store.Now)).Value);
    }

    [Fact]
    public async Task TrimOnlyDeletesOldInactiveTokensEvenWithAFutureCutoff()
    {
        using var store = await TestStore.CreateAsync();
        var tokens = new SqliteAccessTokenRepository(store.Location, store.Clock);
        var revoked = Issue(store, 1);
        var expired = Issue(store, 2, store.Now.AddDays(1));
        var boundary = Issue(store, 3, store.Now.AddDays(2));
        var valid = Issue(store, 4, store.Now.AddDays(33));
        var permanent = Issue(store, 5);
        foreach (var token in new[] { revoked, expired, boundary, valid, permanent })
        {
            Succeeded(await tokens.SaveAsync(token));
        }
        Assert.True(revoked.Revoke(store.Clock).IsSuccess);
        Succeeded(await tokens.SaveAsync(revoked));
        store.Clock.Advance(TimeSpan.FromDays(32));

        Assert.Equal(2, (await tokens.TrimExpiredAndRevokedAsync(store.Now.AddDays(-30))).Value);
        Assert.Null((await tokens.FindByIdAsync(revoked.Id)).Value);
        Assert.Null((await tokens.FindByIdAsync(expired.Id)).Value);
        Assert.NotNull((await tokens.FindByIdAsync(boundary.Id)).Value);
        Assert.Equal(1, (await tokens.TrimExpiredAndRevokedAsync(store.Now.AddDays(2))).Value);
        Assert.Equal(2, (await tokens.CountActiveAsync(store.Now)).Value);
        Assert.NotNull((await tokens.FindByIdAsync(valid.Id)).Value);
        Assert.NotNull((await tokens.FindByIdAsync(permanent.Id)).Value);
    }

    [Fact]
    public async Task AuditRefusesWrongSequenceAndPreviousDigestWithoutAdvancingTip()
    {
        using var store = await TestStore.CreateAsync();
        var audit = new SqliteControlAuditRepository(store.Location, store.Clock);
        var first = Entry(store, 1, AuditDigest.Genesis);
        Succeeded(await audit.AppendAsync(first));
        Assert.IsType<ConflictError>((await audit.AppendAsync(Entry(store, 3, first.EntryDigest))).Error);
        Assert.IsType<ConflictError>((await audit.AppendAsync(Entry(store, 2, AuditDigest.Genesis))).Error);
        Assert.Equal((1L, first.EntryDigest), (await audit.GetTipAsync()).Value);
        Assert.Equal(first.Id, Assert.Single((await audit.QueryAsync(0, 10)).Value).Id);
    }

    [Fact]
    public async Task AuditPagesAndStreamsInOrderAndVerificationDetectsTampering()
    {
        using var store = await TestStore.CreateAsync();
        var audit = new SqliteControlAuditRepository(store.Location, store.Clock);
        var digest = AuditDigest.Genesis;
        for (var sequence = 1; sequence <= 4; sequence++)
        {
            var entry = Entry(store, sequence, digest);
            Succeeded(await audit.AppendAsync(entry));
            digest = entry.EntryDigest;
        }

        Assert.Equal([1L, 2L], (await audit.QueryAsync(0, 2)).Value.Select(e => e.Sequence));
        Assert.Equal([3L, 4L], (await audit.QueryAsync(2, 2)).Value.Select(e => e.Sequence));
        Assert.Empty((await audit.QueryAsync(4, 2)).Value);
        await CheckChainAsync(audit, 0, AuditDigest.Genesis, 4, digest);
        store.Execute("UPDATE audit_entries SET target = 'changed' WHERE sequence = 2");
        await CheckChainAsync(audit, 0, AuditDigest.Genesis, 4, digest, tamperedSequence: 2);
    }

    [Fact]
    public async Task AuditCapCountsOnlyDropsWithinSevenDaysAndKeepsTheSuffixLinkedAfterAgeTrim()
    {
        using var store = await TestStore.CreateAsync();
        var audit = new SqliteControlAuditRepository(store.Location, store.Clock, maxRows: 2,
            retention: TimeSpan.FromDays(10), floor: TimeSpan.FromDays(7));
        var first = Entry(store, 1, AuditDigest.Genesis);
        Succeeded(await audit.AppendAsync(first));
        store.Clock.Advance(TimeSpan.FromDays(7));
        var second = Entry(store, 2, first.EntryDigest);
        Succeeded(await audit.AppendAsync(second));
        var third = Entry(store, 3, second.EntryDigest);
        Succeeded(await audit.AppendAsync(third));
        Assert.Equal(new AuditStoreState(3, third.EntryDigest, 0, 1, first.EntryDigest), (await audit.GetStateAsync()).Value);

        store.Clock.Advance(TimeSpan.FromDays(1));
        var fourth = Entry(store, 4, third.EntryDigest);
        Succeeded(await audit.AppendAsync(fourth));
        Assert.Equal(new AuditStoreState(4, fourth.EntryDigest, 1, 2, second.EntryDigest), (await audit.GetStateAsync()).Value);
        await CheckChainAsync(audit, 2, second.EntryDigest, 4, fourth.EntryDigest);

        store.Clock.Advance(TimeSpan.FromDays(10));
        Assert.Equal(1, (await audit.EnforceRetentionAsync(store.Now)).Value);
        Assert.Equal(new AuditStoreState(4, fourth.EntryDigest, 1, 3, third.EntryDigest), (await audit.GetStateAsync()).Value);
        await CheckChainAsync(audit, 3, third.EntryDigest, 4, fourth.EntryDigest);
    }

    [Fact]
    public async Task AuditRetentionPinsUnanchoredRowsUpToDoubleCapBeforeBoundedEviction()
    {
        using var store = await TestStore.CreateAsync();
        var audit = new SqliteControlAuditRepository(store.Location, store.Clock, maxRows: 3,
            retention: TimeSpan.FromDays(10), floor: TimeSpan.FromDays(7));

        var prev = AuditDigest.Genesis;
        var entries = new List<ControlAuditEntry>();
        var first = Entry(store, 1, prev);
        Succeeded(await audit.AppendAsync(first));
        entries.Add(first);
        prev = first.EntryDigest;
        Succeeded(await audit.RecordAnchoredSequenceAsync(1));

        // Append rows 2..6 while Root anchor remains at 1: unanchored rows stay pinned up to 2 * maxRows (6).
        for (long seq = 2; seq <= 6; seq++)
        {
            var e = Entry(store, seq, prev);
            Succeeded(await audit.AppendAsync(e));
            entries.Add(e);
            prev = e.EntryDigest;
        }

        // Row 1 is already anchored so it may trim, while ALL 5 unanchored rows (2..6) stay pinned up to 2 * maxRows (6).
        Assert.Equal(5L, store.Scalar("SELECT count(*) FROM audit_entries"));
        var stateAtDoubleCap = (await audit.GetStateAsync()).Value;
        Assert.Equal(1L, stateAtDoubleCap.LastAnchoredSequence);
        Assert.Equal(1L, stateAtDoubleCap.LastDroppedSequence);

        // Appending row 7 and 8 exceeds 2 * maxRows (6): hard safety cap trims oldest unanchored row (row 2) boundedly.
        for (long seq = 7; seq <= 8; seq++)
        {
            var e = Entry(store, seq, prev);
            Succeeded(await audit.AppendAsync(e));
            entries.Add(e);
            prev = e.EntryDigest;
        }

        Assert.Equal(6L, store.Scalar("SELECT count(*) FROM audit_entries"));
        var stateAfterHardCap = (await audit.GetStateAsync()).Value;
        Assert.Equal(2L, stateAfterHardCap.LastDroppedSequence);
        Assert.Equal(1L, stateAfterHardCap.LastAnchoredSequence);
    }

    [Fact]
    public async Task TransitionsFilterBeforeLimitingAndEvictOldestOnWrite()
    {
        using var store = await TestStore.CreateAsync();
        var transitions = new SqliteFsmTransitionStore(store.Location, store.Clock, maxRows: 3);
        var first = Transition("engine", store.Now.AddSeconds(-2));
        var next = Transition("engine", store.Now.AddSeconds(-1)) with { Accepted = false, Detail = "busy" };
        var other = Transition("guard", store.Now);
        Succeeded(await transitions.RecordAsync(Transition("engine", store.Now.AddSeconds(-3))));
        Succeeded(await transitions.RecordAsync(first));
        Succeeded(await transitions.RecordAsync(next));
        Succeeded(await transitions.RecordAsync(other));
        Assert.Equal([other, next, first], (await transitions.QueryRecentAsync()).Value);
        Assert.Equal([next, first], (await transitions.QueryRecentAsync("engine")).Value);
        Assert.Equal(next, Assert.Single((await transitions.QueryRecentAsync("engine", 1)).Value));
    }

    [Fact]
    public async Task DefaultTransitionCapRemovesOnlyTheOldestRowAtTenThousand()
    {
        using var store = await TestStore.CreateAsync();
        var transitions = new SqliteFsmTransitionStore(store.Location, store.Clock);
        Succeeded(await transitions.RecordAsync(Transition("oldest", store.Now.AddMinutes(-2))));
        // Seed the other 9,999 rows in one statement, then exercise the real write at the boundary.
        using (var db = store.Open())
        using (var insert = db.Prepare("""
            WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n < 9999)
            INSERT INTO fsm_transitions
                (id, machine_name, from_state, event_name, to_state, at_utc, accepted, operation_id, engine_generation)
            SELECT printf('01900000-0000-7000-8000-%012x', n), 'guard', 'Idle', 'Start', 'Starting', ?1, 1, n, 1
            FROM numbers
            """))
        {
            insert.BindUtc(1, store.Now.AddMinutes(-1));
            insert.Execute();
            Assert.Equal(9999, db.Changes);
        }

        var newest = Transition("engine", store.Now);
        Succeeded(await transitions.RecordAsync(newest));
        Assert.Equal(10_000, store.Scalar("SELECT count(*) FROM fsm_transitions"));
        Assert.Empty((await transitions.QueryRecentAsync("oldest")).Value);
        Assert.Equal(newest, Assert.Single((await transitions.QueryRecentAsync(limit: 1)).Value));
    }

    [Fact]
    public async Task TransitionsRetainExactlyFourteenDays()
    {
        using var store = await TestStore.CreateAsync();
        var transitions = new SqliteFsmTransitionStore(store.Location, store.Clock);
        var first = Transition("guard", store.Now);
        Succeeded(await transitions.RecordAsync(first));
        store.Clock.Advance(TimeSpan.FromDays(14));
        Assert.Equal(0, (await transitions.TrimAsync(store.Now)).Value);
        store.Clock.Advance(TimeSpan.FromTicks(1));
        Succeeded(await transitions.RecordAsync(Transition("engine", store.Now)));
        Assert.Empty((await transitions.QueryRecentAsync("guard")).Value);
        Assert.Single((await transitions.QueryRecentAsync()).Value);
    }

    [Fact]
    public async Task TransitionsChangesOnlyFiltersOutAcceptedSelfTransitions()
    {
        using var store = await TestStore.CreateAsync();
        var transitions = new SqliteFsmTransitionStore(store.Location, store.Clock);
        var heartbeat = new FsmTransitionRecord("NetworkHealthFsm", "Healthy", "ProbeSampled", "Healthy", store.Now.AddSeconds(-2), true, 0, 0, "ok");
        var change = new FsmTransitionRecord("NetworkHealthFsm", "Probing", "ProbeSampled", "Healthy", store.Now.AddSeconds(-1), true, 0, 0, "recovered");
        var refused = new FsmTransitionRecord("RecoveryFsm", "Armed", "RecoveryCooldownElapsed", "Armed", store.Now, false, 0, 0, "refused");
        Succeeded(await transitions.RecordAsync(heartbeat));
        Succeeded(await transitions.RecordAsync(change));
        Succeeded(await transitions.RecordAsync(refused));

        Assert.Equal([refused, change, heartbeat], (await transitions.QueryRecentAsync(changesOnly: false)).Value);
        Assert.Equal([refused, change], (await transitions.QueryRecentAsync(changesOnly: true)).Value);
        Assert.Equal([change], (await transitions.QueryRecentAsync("NetworkHealthFsm", changesOnly: true)).Value);
    }

    [Fact]
    public async Task PreferencesDefaultToLocalRoundTripUtcAndUpgradeFromVersionOne()
    {
        using var store = await TestStore.CreateAsync();
        var preferences = new SqliteUserPreferencesRepository(store.Location);
        var initial = (await preferences.GetAsync()).Value;
        Assert.Equal(DisplayTimeZone.Local, initial.TimeZone);
        Assert.Null(initial.UpdatedAtUtc);

        store.Clock.Advance(TimeSpan.FromMinutes(15));
        var updatedEvent = initial.UpdateTimeZone(DisplayTimeZone.Create("Asia/Taipei").Value, store.Clock);
        Assert.True(updatedEvent.IsSuccess);
        Succeeded(await preferences.SaveAsync(initial));

        var reloaded = (await preferences.GetAsync()).Value;
        Assert.Equal("Asia/Taipei", reloaded.TimeZone.Value);
        Assert.Equal(store.Now, reloaded.UpdatedAtUtc);

        // Verify upgrading a v1-only Platform schema cleanly runs v2 without losing existing rows.
        var v1Root = Path.Combine("/private/tmp", $"switchboard-pref-upgrade-{Guid.NewGuid():N}");
        Directory.CreateDirectory(v1Root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            var location = new StorageLocation(Path.Combine(v1Root, "data", "switchboard-3.db"));
            var v1Migrator = new StoreMigrator(location, [new PlatformStoreMigration()], store.Clock);
            Succeeded(await v1Migrator.MigrateAsync());
            var tokens = new SqliteAccessTokenRepository(location, store.Clock);
            var existing = Issue(store, 99);
            Succeeded(await tokens.SaveAsync(existing));

            var v2Migrator = new StoreMigrator(location, [new PlatformStoreMigration(), new PlatformPreferencesMigration()], store.Clock);
            Succeeded(await v2Migrator.MigrateAsync());
            Assert.NotNull((await tokens.FindByIdAsync(existing.Id)).Value);
            var upgraded = (await new SqliteUserPreferencesRepository(location).GetAsync()).Value;
            Assert.Equal(DisplayTimeZone.Local, upgraded.TimeZone);
            Assert.Null(upgraded.UpdatedAtUtc);
        }
        finally
        {
            Directory.Delete(v1Root, recursive: true);
        }

        // Removed IANA zones fall back to Local so GET and PUT never lock; corrupt control chars still fail closed.
        store.Execute("UPDATE platform_preferences SET display_time_zone = 'Mars/Removed_Zone' WHERE id = 1");
        var fallenBack = (await preferences.GetAsync()).Value;
        Assert.Equal(DisplayTimeZone.Local, fallenBack.TimeZone);
        Assert.Equal(store.Now, fallenBack.UpdatedAtUtc);

        store.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True(fallenBack.UpdateTimeZone(DisplayTimeZone.Utc, store.Clock).IsSuccess);
        Succeeded(await preferences.SaveAsync(fallenBack));
        Assert.Equal(DisplayTimeZone.Utc, (await preferences.GetAsync()).Value.TimeZone);

        store.Execute("UPDATE platform_preferences SET display_time_zone = 'Bad' || char(10) || 'Zone' WHERE id = 1");
        var corrupt = await preferences.GetAsync();
        Assert.True(corrupt.IsFailure);
    }

    private static AccessToken Issue(TestStore store, int index, DateTimeOffset? expires = null) =>
        AccessToken.Issue(AccessTokenLabel.Create($"token-{index}").Value,
            AccessTokenHash.Create($"{index:x64}").Value, AccessPermission.Operate, expires, store.Clock).Value.Token;

    private static FsmTransitionRecord Transition(string machine, DateTimeOffset at) =>
        new(machine, "Idle", "Start", "Starting", at, true, 7, 42);

    private static ControlAuditEntry Entry(TestStore store, long sequence, AuditDigest previous) =>
        ControlAuditEntry.Record(sequence, "operator", ControlActionKind.EngineStarted,
            "engine", true, previous, store.Clock, "started").Value;

    private static async Task CheckChainAsync(SqliteControlAuditRepository audit, long sequence, AuditDigest previous,
        long tip, AuditDigest expectedDigest, long? tamperedSequence = null)
    {
        await foreach (var item in audit.StreamOrderedAsync())
        {
            var entry = item.Value;
            Assert.Equal(++sequence, entry.Sequence);
            Assert.Equal(previous, entry.PreviousDigest);
            Assert.Equal(sequence != tamperedSequence, entry.VerifyDigest());
            previous = entry.EntryDigest;
        }
        Assert.Equal(tip, sequence);
        Assert.Equal(expectedDigest, previous);
    }
}
