using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Persistence;
using static SwitchBoard.Persistence.Tests.TestStore;

namespace SwitchBoard.Persistence.Tests;

public sealed class NetworkPersistenceTests
{
    private const string Digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Fact]
    public async Task FullConfigurationBecomesLiveOnlyAfterCommitAndSurvivesReopen()
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var candidate = FullConfiguration(store);
        var staged = await StageAsync(store, configs, candidate);
        Assert.Equal(1, staged.CandidateRevisionNumber);
        Assert.Null(staged.ExpectedActiveRevisionNumber);
        Assert.Null((await configs.LoadActiveAsync()).Value);
        Assert.Equal(0, LiveRowCount(store));
        var revision = (await configs.GetRevisionAsync(1)).Value;
        Assert.NotNull(revision);
        Assert.False(revision.MaterializedOnRoot);
        Assert.Equal(Digest, revision.CompiledSha256Hex);
        Assert.Equal(CanonicalConfigJsonCodec.Serialize(candidate.Config), revision.CanonicalSnapshotJson);
        foreach (var version in candidate.Secrets)
        {
            Assert.DoesNotContain(version.PayloadJson, revision.CanonicalSnapshotJson, StringComparison.Ordinal);
        }

        await CommitAsync(store, configs, staged, candidate);
        var reopened = new SqliteNetworkConfigStore(store.Location, store.Clock);
        Assert.Empty((await reopened.ListPendingOperationsAsync()).Value);
        Assert.Equal(new ConfigRevisionPointerState(1, 1, null), (await reopened.GetRevisionStateAsync()).Value);
        Assert.True((await reopened.GetRevisionAsync(1)).Value!.MaterializedOnRoot);
        Assert.Equal(11, LiveRowCount(store));
        var loaded = (await reopened.LoadActiveAsync()).Value;
        Assert.NotNull(loaded);
        Assert.Equivalent(candidate.Config, loaded, strict: true);
        Assert.Equal(revision.CanonicalSnapshotJson, CanonicalConfigJsonCodec.Serialize(loaded));
        Assert.IsType<ShadowsocksExitOptions>(loaded.Exits[0].Options);
        Assert.IsType<Socks5ExitOptions>(loaded.Exits[1].Options);
        var and = Assert.IsType<CompoundRoutingRule>(loaded.Rules[0]);
        Assert.Equal(RuleKind.And, and.Operator);
        var or = Assert.IsType<CompoundRuleCondition>(and.Conditions[1]);
        Assert.Equal(RuleKind.Or, or.Operator);
        Assert.Equal(RuleKind.Not, Assert.IsType<CompoundRuleCondition>(or.Conditions[1]).Operator);
        Assert.IsType<LeafRoutingRule>(loaded.Rules[^1]);
        var versions = (await reopened.LoadSecretsForReferencesAsync(
            candidate.Secrets.Select(s => new SecretOwnerLookup(s.SecretId, s.OwnerKind, s.OwnerId)).ToArray())).Value;
        Assert.All(candidate.Secrets, s => Assert.Equal(s.PayloadJson, versions[s.SecretId]));
    }

    [Theory]
    [InlineData(ConfigApplyOutcome.Rejected)]
    [InlineData(ConfigApplyOutcome.RolledBack)]
    public async Task UncommittedCandidatesLeaveLiveRowsAloneAndRecordTerminalOutcome(ConfigApplyOutcome outcome)
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var original = FullConfiguration(store);
        await CommitAsync(store, configs, await StageAsync(store, configs, original), original);
        var firstRule = store.Text("SELECT id FROM cfg_routing_rules WHERE sort_order = 0");
        var staged = await StageAsync(store, configs, new(NetworkConfiguration.CreateDefault(store.Clock), []));
        Assert.Equal(1, staged.ExpectedActiveRevisionNumber);
        Assert.Equal(11, LiveRowCount(store));
        Assert.Equal(firstRule, store.Text("SELECT id FROM cfg_routing_rules WHERE sort_order = 0"));
        Assert.Equivalent(original.Config, (await configs.LoadActiveAsync()).Value, strict: true);

        store.Clock.Advance(TimeSpan.FromMinutes(1));
        Succeeded(await configs.CompleteApplyOperationAsync(staged.OperationId, outcome, null, 1, store.Now, "declined"));
        Assert.Empty((await configs.ListPendingOperationsAsync()).Value);
        Assert.Equal(new ConfigRevisionPointerState(2, 1, null), (await configs.GetRevisionStateAsync()).Value);
        Assert.Equal(firstRule, store.Text("SELECT id FROM cfg_routing_rules WHERE sort_order = 0"));
        Assert.Equivalent(original.Config, (await configs.LoadActiveAsync()).Value, strict: true);
        using var db = store.Open();
        using var row = db.Prepare("""
            SELECT operation_id, outcome, completed_at_utc, detail FROM cfg_apply_operations
            WHERE candidate_revision_no = 2
            """);
        row.RequireRow();
        Assert.Equal(staged.OperationId, row.Id(0));
        Assert.Equal(outcome.ToString(), row.Text(1));
        Assert.Equal(store.Now, row.Utc(2));
        Assert.Equal("declined", row.Text(3));
    }

    [Fact]
    public async Task RestartListsPendingOperationsAndReconciliationRebuildsLiveRowsFromConfirmedRevision()
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var first = new Candidate(NetworkConfiguration.CreateDefault(store.Clock), []);
        await CommitAsync(store, configs, await StageAsync(store, configs, first), first);
        var confirmed = FullConfiguration(store);
        var pending = await StageAsync(store, configs, confirmed);
        var other = await StageAsync(store, configs, first);

        var reopened = new SqliteNetworkConfigStore(store.Location, store.Clock);
        Assert.Equal([
            new ConfigApplyOperationRecord(pending.OperationId, 2, 1, ConfigApplyOutcome.Pending, store.Now, null, null),
            new ConfigApplyOperationRecord(other.OperationId, 3, 1, ConfigApplyOutcome.Pending, store.Now, null, null)
        ], (await reopened.ListPendingOperationsAsync()).Value);
        Assert.IsType<ConflictError>((await reopened.ReconcileActiveRevisionAsync(2, first.Config, 1, store.Now)).Error);
        Assert.Equal(first.Config.Id, (await reopened.LoadActiveAsync()).Value!.Id);

        Succeeded(await reopened.ReconcileActiveRevisionAsync(2, confirmed.Config, 1, store.Now));
        Assert.Equivalent(confirmed.Config, (await reopened.LoadActiveAsync()).Value, strict: true);
        store.Execute("DELETE FROM cfg_exits");
        Assert.IsType<InvalidValueError>((await reopened.LoadActiveAsync()).Error);
        Succeeded(await reopened.ReconcileActiveRevisionAsync(2, confirmed.Config, 1, store.Now));
        Assert.Equal(11, LiveRowCount(store));
        Assert.Equivalent(confirmed.Config, (await reopened.LoadActiveAsync()).Value, strict: true);
        await CommitAsync(store, reopened, pending, confirmed);
        Assert.IsType<ConflictError>((await reopened.CompleteApplyOperationAsync(other.OperationId,
            ConfigApplyOutcome.Committed, first.Config, 3, store.Now)).Error);
        Assert.Equal(other.OperationId, Assert.Single((await reopened.ListPendingOperationsAsync()).Value).OperationId);
        Assert.Equal(new ConfigRevisionPointerState(3, 2, 1), (await reopened.GetRevisionStateAsync()).Value);
    }

    [Fact]
    public async Task SecretVersionsAreInsertOnlyAndBoundToAnExactOwner()
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var candidate = FullConfiguration(store);
        var original = candidate.Secrets[0];
        var wrongOwner = original with { OwnerId = candidate.Config.Exits[1].Id };
        var invalid = candidate with { Secrets = [wrongOwner, .. candidate.Secrets.Skip(1)] };
        Assert.IsType<SecurityViolationError>((await TryStageAsync(store, configs, invalid)).Error);
        Assert.Equal(0, store.Scalar("SELECT count(*) FROM cfg_secrets"));

        await CommitAsync(store, configs, await StageAsync(store, configs, candidate), candidate);
        var overwrite = candidate with { Secrets = [original with { PayloadJson = "{}" }] };
        Assert.IsType<ConflictError>((await TryStageAsync(store, configs, overwrite)).Error);
        Assert.Equal(new ConfigRevisionPointerState(1, 1, null), (await configs.GetRevisionStateAsync()).Value);
        Assert.Empty((await configs.ListPendingOperationsAsync()).Value);
        var versions = (await configs.LoadSecretsForReferencesAsync(
            [new SecretOwnerLookup(original.SecretId, original.OwnerKind, original.OwnerId)])).Value;
        Assert.Equal(original.PayloadJson, versions[original.SecretId]);

        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // Reading a secret version under another owner ID or kind fails closed as NotFoundError (oracle-free).
        var wrongOwnerIdRead = await configs.LoadSecretsForReferencesAsync(
            [new SecretOwnerLookup(original.SecretId, original.OwnerKind, candidate.Config.Exits[1].Id)]);
        Assert.IsType<NotFoundError>(wrongOwnerIdRead.Error);
        var wrongOwnerKindRead = await configs.LoadSecretsForReferencesAsync(
            [new SecretOwnerLookup(original.SecretId, SecretOwnerKind.ProxyProvider, original.OwnerId)]);
        Assert.IsType<NotFoundError>(wrongOwnerKindRead.Error);
        var conflictingOwnersRead = await configs.LoadSecretsForReferencesAsync(
            [
                new SecretOwnerLookup(original.SecretId, original.OwnerKind, original.OwnerId),
                new SecretOwnerLookup(original.SecretId, original.OwnerKind, candidate.Config.Exits[1].Id),
            ]);
        Assert.IsType<InvalidValueError>(conflictingOwnersRead.Error);
    }

    [Theory]
    [InlineData("exit", "cfg_exits")]
    [InlineData("proxy_provider", "cfg_proxy_providers")]
    [InlineData("rule_provider", "cfg_rule_providers")]
    public async Task LiveSecretReferencesRestrictRawDeletion(string kind, string table)
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var candidate = FullConfiguration(store);
        await CommitAsync(store, configs, await StageAsync(store, configs, candidate), candidate);

        using var db = store.Open();
        using (var fk = db.Prepare("""
            SELECT on_delete FROM pragma_foreign_key_list(?1) WHERE "table" = 'cfg_secrets' AND "from" = 'secret_id'
            """))
        {
            fk.Bind(1, table);
            fk.RequireRow();
            Assert.Equal("RESTRICT", fk.Text(0));
        }

        void DeleteVersion()
        {
            using var delete = db.Prepare("DELETE FROM cfg_secrets WHERE owner_kind = ?1");
            delete.Bind(1, kind);
            delete.Execute();
        }

        Assert.IsType<ConflictError>(Assert.Throws<StoreException>(DeleteVersion).Error);
        Assert.Equal(3, store.Scalar("SELECT count(*) FROM cfg_secrets"));

        // The adapter redacts constraint details. Isolate the foreign key as the cause on this connection.
        db.Execute("PRAGMA foreign_keys = OFF");
        db.Execute("BEGIN IMMEDIATE");
        DeleteVersion();
        Assert.Equal(1, db.Changes);
        using (var violations = db.Prepare("PRAGMA foreign_key_check"))
        {
            violations.RequireRow();
            Assert.Equal(table, violations.Text(0));
            Assert.Equal("cfg_secrets", violations.Text(2));
            Assert.False(violations.Read());
        }
        db.Execute("ROLLBACK");
    }

    [Fact]
    public async Task PruningProtectsPointersPendingAndRollbackTargetsWhileCollectingOnlyUnreferencedVersions()
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var owner = EntityId.NewGuidV7(store.Clock);
        var versions = Enumerable.Range(1, 23).Select(i => Rotation(store, owner, i)).ToArray();
        foreach (var version in versions.Take(21))
        {
            await CommitAsync(store, configs, await StageAsync(store, configs, version), version);
        }

        // Put the two oldest revisions first in line for protection, outside the newest 20.
        Succeeded(await configs.ReconcileActiveRevisionAsync(1, versions[0].Config, 2, store.Now));
        var pending = await StageAsync(store, configs, versions[21]);
        var obsolete = await StageAsync(store, configs, versions[22]);
        Succeeded(await configs.CompleteApplyOperationAsync(obsolete.OperationId, ConfigApplyOutcome.Rejected, null, 1, store.Now));
        var archive = new Candidate(NetworkConfiguration.CreateDefault(store.Clock), []);
        for (var revision = 24; revision <= 52; revision++)
        {
            var staged = await StageAsync(store, configs, archive);
            Succeeded(await configs.CompleteApplyOperationAsync(staged.OperationId, ConfigApplyOutcome.Rejected, null, 1, store.Now));
        }

        // Evict demoted revision 3 and rejected revision 23, plus their two secret versions.
        Assert.Equal(4, (await configs.PruneUnreferencedHistoryAndSecretsAsync()).Value);
        Assert.Equal(0, (await configs.PruneUnreferencedHistoryAndSecretsAsync()).Value);
        Assert.Equal(new ConfigRevisionPointerState(52, 1, 2), (await configs.GetRevisionStateAsync()).Value);
        Assert.Equal(pending.OperationId, Assert.Single((await configs.ListPendingOperationsAsync()).Value).OperationId);
        Assert.Equal(50, store.Scalar("SELECT count(*) FROM cfg_revisions"));
        Assert.Equal(50, store.Scalar("SELECT count(*) FROM cfg_apply_operations"));
        Assert.Equal(21, store.Scalar("SELECT count(*) FROM cfg_secrets"));
        var history = (await configs.ListRevisionsAsync()).Value;
        Assert.Equal(Enumerable.Range(1, 52).Where(n => n is not (3 or 23)).Reverse().Select(n => (long)n),
            history.Select(r => r.RevisionNumber));
        Assert.Equal(Enumerable.Range(1, 21).Where(n => n != 3).Reverse().Select(n => (long)n),
            history.Where(r => r.MaterializedOnRoot).Select(r => r.RevisionNumber));
        foreach (var (index, candidate) in versions.Index())
        {
            var version = candidate.Secrets[0];
            var read = await configs.LoadSecretsForReferencesAsync(
                [new SecretOwnerLookup(version.SecretId, version.OwnerKind, version.OwnerId)]);
            if (index + 1 is 3 or 23)
            {
                Assert.IsType<NotFoundError>(read.Error);
            }
            else
            {
                Assert.Equal(version.PayloadJson, read.Value[version.SecretId]);
            }
        }
        Assert.Equal(versions[0].Config.Id, (await configs.LoadActiveAsync()).Value!.Id);
    }

    [Fact]
    public async Task RecoveryModeChangesPreserveTheTrippedCircuitAndUtcActionBudgetAcrossRestarts()
    {
        using var store = await TestStore.CreateAsync();
        var repository = new SqliteRecoveryPolicyRepository(store.Location);
        Assert.Null((await repository.LoadStateAsync()).Value);
        var policy = RecoveryPolicy.CreateDefault(store.Clock);
        Assert.True(policy.ChangeMode(RecoveryMode.Auto, store.Clock).IsSuccess);
        Assert.True(policy.TripCircuit(store.Clock).IsSuccess);
        DateTimeOffset[] actions = [store.Now.AddMinutes(-13), store.Now.AddMinutes(-4), store.Now.AddTicks(-1)];
        Succeeded(await repository.SaveStateAsync(policy, actions));

        var reopened = new SqliteRecoveryPolicyRepository(store.Location);
        var saved = (await reopened.LoadStateAsync()).Value;
        Assert.NotNull(saved);
        Assert.Equal(RecoveryMode.Auto, saved.Policy.Mode);
        Assert.True(saved.Policy.CircuitTripped);
        Assert.Equal(actions, saved.ActionTimestampsUtc);
        store.Clock.Advance(TimeSpan.FromSeconds(5));
        Assert.True(saved.Policy.ChangeMode(RecoveryMode.Off, store.Clock).IsSuccess);
        Succeeded(await reopened.SaveAsync(saved.Policy));
        var invalid = actions[0].ToOffset(TimeSpan.FromHours(-3));
        Assert.IsType<InvalidValueError>((await reopened.SaveStateAsync(saved.Policy, [invalid])).Error);

        var loaded = (await new SqliteRecoveryPolicyRepository(store.Location).LoadStateAsync()).Value;
        Assert.NotNull(loaded);
        Assert.Equal(policy.Id, loaded.Policy.Id);
        Assert.Equal(store.Now, loaded.Policy.UpdatedAtUtc);
        Assert.Equal(RecoveryMode.Off, loaded.Policy.Mode);
        Assert.True(loaded.Policy.CircuitTripped);
        Assert.Equal(actions, loaded.ActionTimestampsUtc);
        Assert.All(loaded.ActionTimestampsUtc, time => Assert.Equal(TimeSpan.Zero, time.Offset));
    }

    [Fact]
    public async Task MaterializedAssetsEnforceEachKindLimitAndAllowReplacementAt196Rows()
    {
        using var store = await TestStore.CreateAsync();
        var assets = new SqliteMaterializedAssetRepository(store.Location);
        var limits = new[]
        {
            (MaterializedAssetKind.Geodata, 4),
            (MaterializedAssetKind.ProxyProvider, 64),
            (MaterializedAssetKind.RuleProvider, 128)
        };
        foreach (var (kind, limit) in limits)
        {
            var asset = new MaterializedAssetDto(kind, "extra", Digest, 123, null, store.Now);
            for (var i = 0; i < limit; i++)
            {
                Succeeded(await assets.UpsertPromotedAsync(asset with { Name = $"asset-{i}" }));
            }
            Assert.IsType<ConflictError>((await assets.UpsertPromotedAsync(asset)).Error);
            var saved = (await assets.ListByKindAsync(kind)).Value;
            Assert.Equal(limit, saved.Count);
            Assert.All(saved, row => Assert.Equal(kind, row.AssetKind));
            Assert.DoesNotContain(asset, saved);
        }
        var replacement = new MaterializedAssetDto(MaterializedAssetKind.Geodata, "asset-0",
            new string('a', 64), 321, "v2", store.Now);
        Succeeded(await assets.UpsertPromotedAsync(replacement));
        var all = (await assets.ListAllAsync()).Value;
        Assert.Equal(196, all.Count);
        Assert.Contains(replacement, all);
    }

    [Theory]
    [InlineData('a', 63)]
    [InlineData('a', 65)]
    [InlineData('g', 64)]
    public async Task InvalidAssetDigestsAreRefusedBeforePromotion(char digit, int length)
    {
        using var store = await TestStore.CreateAsync();
        var assets = new SqliteMaterializedAssetRepository(store.Location);
        var asset = new MaterializedAssetDto(MaterializedAssetKind.Geodata, "geo", new string(digit, length),
            123, null, store.Now);
        Assert.IsType<InvalidValueError>((await assets.UpsertPromotedAsync(asset)).Error);
        Assert.Empty((await assets.ListAllAsync()).Value);
    }

    private sealed record Candidate(NetworkConfiguration Config, StoredSecretVersion[] Secrets);

    private static long LiveRowCount(TestStore store) => store.Scalar("""
        SELECT (SELECT count(*) FROM cfg_engine_settings) + (SELECT count(*) FROM cfg_exits)
             + (SELECT count(*) FROM cfg_proxy_providers) + (SELECT count(*) FROM cfg_rule_providers)
             + (SELECT count(*) FROM cfg_proxy_groups) + (SELECT count(*) FROM cfg_routing_rules)
        """);

    [Fact]
    public async Task LegacyV1GlobalRevisionWithoutTargetOrWithGlobalGroupLoadsUnchangedOnUpgrade()
    {
        using var store = await TestStore.CreateAsync();
        var configs = new SqliteNetworkConfigStore(store.Location, store.Clock);
        var baseline = FullConfiguration(store);
        var legacyJson = CanonicalConfigJsonCodec.Serialize(baseline.Config)
            .Replace("\"interfaceName\":\"en1\",\"mode\":1,", "\"interfaceName\":\"en1\",\"mode\":2,", StringComparison.Ordinal)
            .Replace("\"name\":\"Preferred\"", "\"name\":\"GLOBAL\"", StringComparison.Ordinal)
            .Replace("\"target\":\"Preferred\"", "\"target\":\"GLOBAL\"", StringComparison.Ordinal);
        Assert.DoesNotContain("globalTarget", legacyJson, StringComparison.Ordinal);
        Assert.True(CanonicalConfigJsonCodec.Deserialize(legacyJson, requireCanonicalEncoding: true).IsFailure);

        var parsed = CanonicalConfigJsonCodec.DeserializeStored(legacyJson, requireCanonicalEncoding: true);
        Assert.True(parsed.IsSuccess, parsed.IsFailure ? parsed.Error.Message : null);
        Assert.Equal(RoutingMode.Global, parsed.Value.Basic.Mode);
        Assert.Null(parsed.Value.Basic.GlobalTarget);
        Assert.Equal(legacyJson, CanonicalConfigJsonCodec.Serialize(parsed.Value));
        Assert.DoesNotContain(parsed.Value.BuildGlobalCandidates(), name => string.Equals(name, "GLOBAL", StringComparison.OrdinalIgnoreCase));

        var secrets = baseline.Secrets;
        var staged = await configs.StageCandidateAsync(EntityId.NewGuidV7(store.Clock), baseline.Config,
            CanonicalConfigJsonCodec.Serialize(baseline.Config), secrets, ContentDigest.Create(Digest).Value,
            true, "operator", "baseline", store.Now);
        Succeeded(await configs.CompleteApplyOperationAsync(staged.Value.OperationId, ConfigApplyOutcome.Committed,
            baseline.Config, staged.Value.CandidateRevisionNumber, store.Now));

        // Simulate an upgraded alpha.13 database row holding a retained legacy Global revision and active legacy Global state.
        Assert.True((await SwitchBoard.Network.Persistence.SqliteStoreConnection.Write(store.Location, CancellationToken.None, db =>
        {
            db.Execute("UPDATE cfg_revisions SET canonical_snapshot_json = ? WHERE revision_no = 1", legacyJson);
            db.Execute("UPDATE cfg_engine_settings SET basic_json = replace(basic_json, '\"mode\":1,', '\"mode\":2,') WHERE id = 1");
            db.Execute("UPDATE cfg_proxy_groups SET name = 'GLOBAL' WHERE sort_order = 0");
            db.Execute("UPDATE cfg_routing_rules SET rule_json = replace(rule_json, '\"target\":\"Preferred\"', '\"target\":\"GLOBAL\"') WHERE sort_order = 0");
            return 0;
        })).IsSuccess);

        var loaded = await configs.LoadActiveAsync();
        Assert.True(loaded.IsSuccess, loaded.IsFailure ? loaded.Error.Message : null);
        Assert.NotNull(loaded.Value);
        Assert.Equal(RoutingMode.Global, loaded.Value.Basic.Mode);
        Assert.Null(loaded.Value.Basic.GlobalTarget);
        Assert.Equal("GLOBAL", loaded.Value.ProxyGroups[0].Name.Value);

        var revisions = await configs.ListRevisionsAsync();
        Assert.True(revisions.IsSuccess);
        Assert.Equal(legacyJson, Assert.Single(revisions.Value).CanonicalSnapshotJson);

        var pruned = await configs.PruneUnreferencedHistoryAndSecretsAsync();
        Assert.True(pruned.IsSuccess, pruned.IsFailure ? pruned.Error.Message : null);

        // Rolling back / reconciling back to legacy Global rev 1 after moving to a modern Global rev 2 must succeed.
        var modernGlobalBasic = BasicEngineSettings.Create(
            baseline.Config.Basic.ProxyPort, baseline.Config.Basic.HttpPort, baseline.Config.Basic.SocksPort,
            baseline.Config.Basic.AllowLan, baseline.Config.Basic.BindAddress, baseline.Config.Basic.InterfaceName,
            RoutingMode.Global, baseline.Config.Basic.Ipv6, baseline.Config.Basic.LogLevel,
            baseline.Config.Basic.UnifiedDelay, baseline.Config.Basic.TcpConcurrent,
            baseline.Config.Basic.KeepAliveIntervalSeconds, baseline.Config.Basic.GeodataMode,
            ProxyName.Create("Preferred").Value).Value;
        var modernGlobal = NetworkConfiguration.Create(
            baseline.Config.Traffic, modernGlobalBasic, baseline.Config.Profile, baseline.Config.Tunnel,
            baseline.Config.Dns, baseline.Config.Sniffer, baseline.Config.Exits, baseline.Config.ProxyProviders,
            baseline.Config.RuleProviders, baseline.Config.ProxyGroups, baseline.Config.Rules, store.Clock).Value;
        var stagedModern = await StageAsync(store, configs, new(modernGlobal, []));
        await CommitAsync(store, configs, stagedModern, new(modernGlobal, []));

        var reconciledLegacy = await configs.ReconcileActiveRevisionAsync(1, parsed.Value, null, store.Now);
        Assert.True(reconciledLegacy.IsSuccess, reconciledLegacy.IsFailure ? reconciledLegacy.Error.Message : null);

        var rolledBack = await configs.LoadActiveAsync();
        Assert.True(rolledBack.IsSuccess, rolledBack.IsFailure ? rolledBack.Error.Message : null);
        Assert.NotNull(rolledBack.Value);
        Assert.Equal(RoutingMode.Global, rolledBack.Value.Basic.Mode);
        Assert.Null(rolledBack.Value.Basic.GlobalTarget);
        Assert.Equal("GLOBAL", rolledBack.Value.ProxyGroups[0].Name.Value);
    }

    private static ValueTask<Result<StagedCandidateResult>> TryStageAsync(TestStore store,
        SqliteNetworkConfigStore configs, Candidate candidate) =>
        configs.StageCandidateAsync(EntityId.NewGuidV7(store.Clock), candidate.Config,
            CanonicalConfigJsonCodec.Serialize(candidate.Config), candidate.Secrets, ContentDigest.Create(Digest).Value,
            true, "operator", "update", store.Now);

    private static async Task<StagedCandidateResult> StageAsync(TestStore store, SqliteNetworkConfigStore configs,
        Candidate candidate) => (await TryStageAsync(store, configs, candidate)).Value;

    private static async Task CommitAsync(TestStore store, SqliteNetworkConfigStore configs,
        StagedCandidateResult staged, Candidate candidate) =>
        Succeeded(await configs.CompleteApplyOperationAsync(staged.OperationId, ConfigApplyOutcome.Committed,
            candidate.Config, staged.CandidateRevisionNumber, store.Now));

    private static Candidate Rotation(TestStore store, Guid owner, int version)
    {
        var secret = new StoredSecretVersion(SecretReference.New(store.Clock), SecretOwnerKind.Exit,
            owner, $"{{\"version\":{version}}}", store.Now);
        var config = NetworkConfiguration.Create(TrafficSettings.CreateDefault(), BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(), TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(), [Exit(secret)], [], [], [], [], store.Clock).Value;
        return new(config, [secret]);
    }

    private static ExitSpec Exit(StoredSecretVersion version) =>
        ExitSpec.Create(version.OwnerId, ProxyName.Create("West").Value, ExitProtocol.Shadowsocks,
            HostEndpoint.Create("west.example.test").Value, ListenPort.Create(8443).Value, true, false,
            ShadowsocksExitOptions.Create("aes-256-gcm", udp: true, plugin: "obfs",
                pluginMode: "tls", pluginHost: "cdn.example.test").Value, version.SecretId).Value;

    private static Candidate FullConfiguration(TestStore store)
    {
        var clock = store.Clock;
        var traffic = TrafficSettings.Create(TrafficMode.SystemProxy, GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(45), false, ["localhost", "*.example.test"]).Value;
        var basic = BasicEngineSettings.Create(ProxyPort.Create(7894).Value, ListenPort.Create(7895).Value,
            ListenPort.Create(7896).Value, false, BindHost.Loopback, NetworkInterfaceName.Create("en1").Value,
            RoutingMode.Rule, true, EngineLogLevel.Warning, false, true, 51, true).Value;
        var profile = EngineProfileSettings.Create(storeSelected: false, storeSyntheticIpMap: true).Value;
        var tunnel = TunnelSettings.Create(true, TunnelStack.Userspace, true, false, false, true, 1420,
            ["udp://127.0.0.1:53"], [NetworkCidr.Create("192.0.2.0/24").Value],
            [NetworkCidr.Create("192.0.2.128/25").Value], endpointIndependentNat: true).Value;
        var filter = DnsFallbackFilterSettings.Create(true, "US", ["test"],
            [NetworkCidr.Create("203.0.113.0/24").Value], ["example.test"]).Value;
        var dns = DnsSettings.Create(true, LoopbackListenEndpoint.Create("127.0.0.1:5454").Value, true,
            DnsResolutionMode.SyntheticIp, SyntheticIpPool.Create("198.18.0.0/16").Value, ["*.local"],
            ["192.0.2.1"], ["192.0.2.2"], ["https://dns.example.test/query"], ["192.0.2.3"], filter).Value;
        var sniffer = SnifferSettings.Create(true, false, true, false, new Dictionary<SniffProtocol, ProtocolSniffRule>
        {
            [SniffProtocol.Tls] = ProtocolSniffRule.Create(["443", "8443"], true).Value,
            [SniffProtocol.Http] = ProtocolSniffRule.Create(["80"], false).Value
        }, ["skip.example.test"], ["force.example.test"]).Value;

        StoredSecretVersion Version(SecretOwnerKind kind) =>
            new(SecretReference.New(clock), kind, EntityId.NewGuidV7(clock), $"{{\"fixture\":\"{kind}\"}}", store.Now);
        var exitVersion = Version(SecretOwnerKind.Exit);
        var proxyVersion = Version(SecretOwnerKind.ProxyProvider);
        var ruleVersion = Version(SecretOwnerKind.RuleProvider);
        var west = Exit(exitVersion);
        var east = ExitSpec.Create(EntityId.NewGuidV7(clock), ProxyName.Create("East").Value, ExitProtocol.Socks5,
            HostEndpoint.Create("east.example.test").Value, ListenPort.Create(1080).Value, false, true,
            Socks5ExitOptions.Create(tls: true, udp: false).Value).Value;
        var remote = ProxyProviderSpec.Create(proxyVersion.OwnerId, ProviderName.Create("Remote").Value,
            ProviderSourceKind.Remote, remoteUrlSecretRef: proxyVersion.SecretId, refreshIntervalSeconds: 3600,
            healthCheckUrl: SafeHttpUrl.Create("https://health.example.test/check").Value,
            healthCheckIntervalSeconds: 300, healthCheckLazy: false).Value;
        var local = ProxyProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Local").Value,
            ProviderSourceKind.LocalFile, localFilePath: SafeRelativeFilePath.Create("proxies/local.yaml").Value).Value;
        var domains = RuleProviderSpec.Create(ruleVersion.OwnerId, ProviderName.Create("Domains").Value,
            ProviderSourceKind.Remote, RuleSetBehavior.Domain, RuleSetFormat.Structured,
            remoteUrlSecretRef: ruleVersion.SecretId, refreshIntervalSeconds: 1800).Value;
        var addresses = RuleProviderSpec.Create(EntityId.NewGuidV7(clock), ProviderName.Create("Addresses").Value,
            ProviderSourceKind.LocalFile, RuleSetBehavior.IpCidr, RuleSetFormat.PlainText,
            localFilePath: SafeRelativeFilePath.Create("rules/local.txt").Value).Value;
        var group = ProxyGroupSpec.Create(EntityId.NewGuidV7(clock), GroupName.Create("Preferred").Value,
            ProxyGroupKind.Select, [west.Name, east.Name], [remote.Name, local.Name]).Value;
        var not = CompoundRuleCondition.Create(RuleKind.Not,
            [LeafRuleCondition.Create(RuleKind.Domain, "skip.example.test").Value]).Value;
        var or = CompoundRuleCondition.Create(RuleKind.Or,
            [LeafRuleCondition.Create(RuleKind.RuleSet, domains.Name.Value).Value, not]).Value;
        var and = CompoundRoutingRule.Create(RuleKind.And,
            [LeafRuleCondition.Create(RuleKind.Network, "TCP").Value, or], group.Name.ToProxyName()).Value;
        var byAddress = LeafRoutingRule.Create(RuleKind.RuleSet, addresses.Name.Value, east.Name).Value;
        var config = NetworkConfiguration.Create(traffic, basic, profile, tunnel, dns, sniffer,
            [west, east], [remote, local], [domains, addresses], [group],
            [and, byAddress, LeafRoutingRule.CreateMatch(ProxyName.Direct).Value], clock).Value;
        return new(config, [exitVersion, proxyVersion, ruleVersion]);
    }
}
