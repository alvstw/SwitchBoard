using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Composition.Updates;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.MacOS.Tampering;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.MacOS;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Release;
using Xunit;

namespace SwitchBoard.Daemon.Tests;

public sealed class MediumSecurityHardeningTests
{
    [Fact]
    public async Task SignedReleaseFeedClientRejectsIneligibleChannelWithoutPoisoningSequenceFloor()
    {
        var root = Directory.CreateTempSubdirectory("sb-feed-m1-");
        try
        {
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 13, 12, 0, 0, TimeSpan.Zero));
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var pin = ReleaseSigningPublicKey.Create("active", key.ExportSubjectPublicKeyInfo()).Value;
            var ring = ReleaseTrustRing.Create(pin).Value;
            var stateDir = Path.Combine(root.FullName, "state");
            Directory.CreateDirectory(stateDir);
            var feedBase = "https://updates.example.test/feed";
            File.WriteAllText(Path.Combine(stateDir, "update-policy.json"),
                JsonSerializer.Serialize(new UpdatePolicyDocument(1, ReleaseChannel.Stable, UpdateMode.NotifyOnly,
                    clock.GetUtcNow(), feedBase), ReleaseJsonContext.Default.UpdatePolicyDocument));
            File.WriteAllText(Path.Combine(stateDir, "release-state.json"),
                """{"schemaVersion":1,"current":{"version":"1.0.0"},"lastManifestSequence":3}""");

            using var stubFeed = new MutableFeed();
            using var client = SignedReleaseFeedClient.CreateForTesting(stateDir, clock, ring, stubFeed,
                PinnedReleaseTrust.DefaultDownloadUrlPrefix);

            // Feed serves a signed Alpha manifest with sequence 99 to a Stable subscriber.
            stubFeed.Set(key, clock.GetUtcNow(), "1.2.0-alpha.1", ReleaseChannel.Alpha, sequence: 99);
            var poisoned = await client.CheckNowAsync();
            Assert.IsType<SecurityViolationError>(poisoned.Error);

            // A legitimate Stable manifest at sequence 10 (< 99) must still succeed because _highestSequence was NOT poisoned.
            stubFeed.Set(key, clock.GetUtcNow(), "1.1.0", ReleaseChannel.Stable, sequence: 10);
            var valid = await client.CheckNowAsync();
            Assert.True(valid.IsSuccess);
            Assert.Equal("1.1.0", valid.Value.AvailableVersion);
            Assert.Equal(10, valid.Value.ManifestSequence);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task AuditRecorderCatchesUpMissedRowsSequentiallyAfterTransientRootOutage()
    {
        var root = Directory.CreateTempSubdirectory("sb-audit-m2-");
        try
        {
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 13, 12, 0, 0, TimeSpan.Zero));
            var location = new TestLocation(Path.Combine(root.FullName, "switchboard-3.db"));
            var migrator = new StoreMigrator(location, [new PlatformStoreMigration()], clock);
            Assert.True((await migrator.MigrateAsync()).IsSuccess);

            var repository = new SqliteControlAuditRepository(location, clock);
            var anchor = new FlakyRootAnchor();
            var recorder = new AuditRecorder(repository, anchor, clock);

            // Row 1 succeeds on both store and Root anchor.
            var first = await recorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, "r1");
            Assert.True(first.IsSuccess && first.Value);
            Assert.Equal(1, anchor.Sequence);

            // Simulate transient Root outage for rows 2 and 3.
            anchor.Unavailable = true;
            var second = await recorder.RecordSystemEventAsync(ControlActionKind.TamperingDriftDetected, "machine:tampering", true, "r2");
            var third = await recorder.RecordSystemEventAsync(ControlActionKind.BaselineAnchorMismatch, "machine:baseline", false, "r3");
            Assert.True(second.IsSuccess && !second.Value);
            Assert.True(third.IsSuccess && !third.Value);
            Assert.Equal(1, anchor.Sequence);

            // Root comes back; row 4 hits Conflict on direct advance (seq 4 vs tip 1) and sequentially replays 2 -> 3 -> 4!
            anchor.Unavailable = false;
            var fourth = await recorder.RecordSystemEventAsync(ControlActionKind.RecoveryActionRecorded, "recovery:Test", true, "r4");
            Assert.True(fourth.IsSuccess && fourth.Value);
            Assert.Equal(4, anchor.Sequence);
            Assert.Equal([1L, 2L, 3L, 4L], anchor.AcceptedSequences);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public void MacLocalAssetFileOpenerRejectsSymlinksAndDirectoriesWhileOpeningRegularFiles()
    {
        var root = Directory.CreateTempSubdirectory("sb-opener-m4-");
        try
        {
            var file = Path.Combine(root.FullName, "asset.dat");
            File.WriteAllBytes(file, "geodata-bytes"u8.ToArray());
            var link = Path.Combine(root.FullName, "asset.link");
            File.CreateSymbolicLink(link, file);

            var opener = new MacLocalAssetFileOpener();
            Assert.IsType<InvalidValueError>(opener.OpenRegularNoFollow(link, 1024).Error);
            Assert.IsType<InvalidValueError>(opener.OpenRegularNoFollow(root.FullName, 1024).Error);
            Assert.IsType<InvalidValueError>(opener.OpenRegularNoFollow(file, 4).Error);

            var ok = opener.OpenRegularNoFollow(file, 1024);
            Assert.True(ok.IsSuccess);
            using var stream = ok.Value;
            using var reader = new StreamReader(stream);
            Assert.Equal("geodata-bytes", reader.ReadToEnd());
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task GlobalNoTraceContextRefusalLogAndDisjointTokenActorIdentifiersAreEnforced()
    {
        var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 13, 12, 0, 0, TimeSpan.Zero));
        var emitted = new List<string>();
        using (var log = new RefusalLog(clock, TimeSpan.FromSeconds(30), emitted.Add))
        {
            log.Record(RefusalReason.Unauthorized, "sb_never_logged_secret", "/v1/secret");
            log.Record(RefusalReason.Unauthorized);
            log.Record(RefusalReason.InsufficientPermission, "token:019c0000-0000-7000-8000-000000000001", "/v1/network/config");
            for (var i = 0; i < RefusalLog.MaxBuckets + 5; i++)
            {
                log.Record(RefusalReason.InsufficientPermission, $"token:{i}", "/v1/network/config");
            }

            Assert.Empty(emitted);
            clock.Advance(TimeSpan.FromSeconds(31));
            log.Record(RefusalReason.InvalidHost);
            log.Dispose();
            // M-08: Any refusal arriving after Dispose() must flush immediately instead of being stranded.
            log.Record(RefusalReason.ForbiddenOrigin);
        }

        Assert.Equal(2, emitted.Count);
        var line = emitted[0];
        Assert.DoesNotContain("sb_never_logged_secret", line, StringComparison.Ordinal);
        Assert.Contains("Unauthorized=2", line, StringComparison.Ordinal);
        Assert.Contains("InsufficientPermission(token:019c0000-0000-7000-8000-000000000001@/v1/network/config)=1", line, StringComparison.Ordinal);
        Assert.Contains("Overflow=", line, StringComparison.Ordinal);
        Assert.Contains("ForbiddenOrigin=1", emitted[1], StringComparison.Ordinal);

        // Host installs NoTraceContext globally and bearer tokens labeled "uid:501" use disjoint token:<id> actor IDs.
        await using var app = await DaemonSandbox.StartAsync();
        Assert.IsType<NoTraceContext>(DistributedContextPropagator.Current);

        var spoofed = await app.IssueAsync(AccessPermission.Administer, "uid:501");
        var me = await app.JsonAsync(HttpMethod.Get, "/v1/platform/auth/me", spoofed);
        var identifier = me.GetProperty("actor").GetProperty("identifier").GetString();
        Assert.Equal($"token:{spoofed.Token.Id:D}", identifier);
        Assert.NotEqual("uid:501", identifier);
    }

    [Fact]
    public async Task PostureRegressionEmitsChainedSystemAuditEntry()
    {
        var root = Directory.CreateTempSubdirectory("sb-fsm-audit-m9-");
        try
        {
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 13, 12, 0, 0, TimeSpan.Zero));
            var location = new TestLocation(Path.Combine(root.FullName, "switchboard-3.db"));
            var migrator = new StoreMigrator(location, [new PlatformStoreMigration()], clock);
            Assert.True((await migrator.MigrateAsync()).IsSuccess);

            var repository = new SqliteControlAuditRepository(location, clock);
            var anchor = new FlakyRootAnchor();
            var recorder = new AuditRecorder(repository, anchor, clock);
            var transitions = new SqliteFsmTransitionStore(location, clock);
            var events = new EventStreamHub();
            var version = MacOSVersion.Create("27.2.1").Value;
            var verifiedOn = VerifiedVersions.Of("27.2.1", "27.2.1");
            var expose = false;

            var host = new MachinePostureHost(
                (at, _, _) => ValueTask.FromResult(MachinePosture.From(at,
                    ProtectionFacts.All.Select(f =>
                        (f.IsSwitch
                            ? PostureReading.Switched(f.Protection,
                                f.Protection == Protection.SystemIntegrityProtection ? !expose : f.Sense == ProtectionSense.OnProtects,
                                "test", at, "ok")
                            : f.Tells == ReadingState.Version
                                ? PostureReading.Versioned(f.Protection, DataVersion.Create("1.0").Value, "test", at, "ok")
                                : PostureReading.OfMembers(f.Protection, [], "test", at, "ok"))
                        .TakenOn(version, verifiedOn)))),
                transitions, events, clock, null, recorder);

            Assert.True((await host.ScanNowAsync(AccessPermission.Administer)).IsSuccess);
            Assert.Empty((await repository.QueryAsync(0, 10)).Value);

            expose = true;
            Assert.True((await host.ScanNowAsync(AccessPermission.Administer)).IsSuccess);
            var entries = (await repository.QueryAsync(0, 10)).Value;
            var regressed = Assert.Single(entries);
            Assert.Equal("system:daemon", regressed.Actor);
            Assert.Equal(ControlActionKind.PostureRegressed, regressed.ActionKind);
            Assert.Equal("machine:posture", regressed.Target);
            Assert.True(regressed.VerifyDigest());
            Assert.Equal(1, anchor.Sequence);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("http://www.gstatic.com/generate_204")]
    [InlineData("https://10.0.0.1/probe")]
    [InlineData("https://192.168.1.1/probe")]
    [InlineData("https://100.64.0.1/probe")]
    [InlineData("https://[fd00::1]/probe")]
    [InlineData("https://router.local/probe")]
    [InlineData("https://service.internal/probe")]
    [InlineData("https://user@example.com/probe")]
    public async Task DelayTestEndpointRejectsNonHttpsPrivateLocalAndUserInfoUrls(string badUrl)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var op = await app.IssueAsync(AccessPermission.Operate);
        var error = await app.JsonAsync(HttpMethod.Post, "/v1/network/routing/delay", op,
            new { exitName = "Tokyo 01", testUrl = badUrl, timeoutMilliseconds = 2000 },
            HttpStatusCode.BadRequest);
        Assert.Equal("InvalidValue", error.GetProperty("code").GetString());
    }

    [Fact]
    public async Task LeakAuditExcludesBlackholeRoutesFromForwardingCoverage()
    {
        var blackholeRoutes = new StaticRoutes(new RouteSurveySnapshot(
            new DateTimeOffset(2026, 12, 13, 12, 0, 0, TimeSpan.Zero),
            "en0",
            Truncated: false,
            [new ObservedRouteDto("1.0.0.0/9", "link#9", "utun5", "USBc", false, false)]));
        await using var app = await DaemonSandbox.StartAsync(routes: blackholeRoutes);
        var admin = await app.IssueAsync(AccessPermission.Administer);
        var candidate = app.Candidate();
        var apply = await app.JsonAsync(HttpMethod.Put, "/v1/network/config", admin, candidate, HttpStatusCode.Accepted);
        var opId = apply.GetProperty("operationId").GetGuid();
        var settled = await app.JsonAsync(HttpMethod.Get, $"/v1/network/config/operations/{opId:D}", admin);
        Assert.Equal("Committed", settled.GetProperty("outcome").GetString());

        var audit = await app.JsonAsync(HttpMethod.Post, "/v1/network/leak-audit", admin);
        var missing = audit.GetProperty("missingEvidence").EnumerateArray().Select(e => e.GetString()).ToArray();
        Assert.Contains("EffectiveTunnelRouteCoverage", missing);
    }

    [Fact]
    public void MacLocalAssetFileOpenerRejectsMixedCasePathInsideForbiddenRootViaFGetPath()
    {
        var root = Directory.CreateTempSubdirectory("sb-m01-case-");
        try
        {
            var forbiddenDir = Path.Combine(root.FullName, "SwitchBoard");
            Directory.CreateDirectory(forbiddenDir);
            var secretFile = Path.Combine(forbiddenDir, "state.dat");
            File.WriteAllBytes(secretFile, "private-install-bytes"u8.ToArray());

            var opener = new MacLocalAssetFileOpener();
            // Mixed-case path into the forbidden installation root must be caught via F_GETPATH + OrdinalIgnoreCase.
            var mixedCasePath = Path.Combine(root.FullName, "switchboard", "STATE.DAT");
            Assert.IsType<SecurityViolationError>(opener.OpenRegularNoFollow(secretFile, 1024, forbiddenDir).Error);
            if (File.Exists(mixedCasePath))
            {
                Assert.IsType<SecurityViolationError>(opener.OpenRegularNoFollow(mixedCasePath, 1024, forbiddenDir).Error);
            }

            // A sibling file outside the forbidden root remains readable.
            var outsideFile = Path.Combine(root.FullName, "SwitchBoardOutside.dat");
            File.WriteAllBytes(outsideFile, "external-bytes"u8.ToArray());
            using var opened = opener.OpenRegularNoFollow(outsideFile, 1024, forbiddenDir).Value;
            using var reader = new StreamReader(opened);
            Assert.Equal("external-bytes", reader.ReadToEnd());

            // M-01: Non-directory forbidden root (ENOTDIR) must fail closed instead of falling back to lexical path checks.
            Assert.IsType<SecurityViolationError>(opener.OpenRegularNoFollow(outsideFile, 1024, outsideFile).Error);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task AuditVerificationSurfacesAnchorGapWhenRootLagsPastBoundedDoubleCap()
    {
        var root = Directory.CreateTempSubdirectory("sb-m06-gap-");
        try
        {
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 14, 0, 0, 0, TimeSpan.Zero));
            var location = new TestLocation(Path.Combine(root.FullName, "switchboard-3.db"));
            var migrator = new StoreMigrator(location, [new PlatformStoreMigration()], clock);
            Assert.True((await migrator.MigrateAsync()).IsSuccess);

            var repository = new CappedAuditRepository(maxRows: 2);
            var anchor = new FlakyRootAnchor();
            var recorder = new AuditRecorder(repository, anchor, clock);
            var handlers = new AuditHandlers(repository, anchor, new SqliteFsmTransitionStore(location, clock));

            // Row 1 anchors cleanly.
            Assert.True((await recorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, "r1")).Value);
            Assert.Equal(1, anchor.Sequence);
            Assert.False(recorder.HasAnchorGap);

            // Root goes down while rows 2..6 are written (exceeds 2 * maxRows = 4 -> row 2 evicted).
            anchor.Unavailable = true;
            for (var i = 2; i <= 6; i++)
            {
                var r = await recorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, $"r{i}");
                Assert.True(r.IsSuccess && !r.Value);
            }

            // Even while Root remains offline, HasAnchorGap and VerifyAsync must immediately report the eviction gap.
            Assert.True(recorder.HasAnchorGap);
            var offlineVerified = (await handlers.VerifyAsync(new VerifyAuditChainCommand())).Value;
            Assert.True(offlineVerified.ChainValid);
            Assert.False(offlineVerified.AnchorAvailable);
            Assert.True(offlineVerified.AnchorGap);
            Assert.Contains("AuditAnchorGap", offlineVerified.FailureDetail, StringComparison.Ordinal);

            // Root recovers; catch-up detects that row 2 was trimmed and sets HasAnchorGap + VerifyAsync surfaces AnchorGap!
            anchor.Unavailable = false;
            var afterRecovery = await recorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, "r7");
            Assert.True(afterRecovery.IsSuccess && !afterRecovery.Value);
            Assert.True(recorder.HasAnchorGap);

            var verified = (await handlers.VerifyAsync(new VerifyAuditChainCommand())).Value;
            Assert.True(verified.ChainValid);
            Assert.True(verified.AnchorAvailable);
            Assert.False(verified.AnchorMatched);
            Assert.True(verified.AnchorGap);
            Assert.Contains("AuditAnchorGap", verified.FailureDetail, StringComparison.Ordinal);

            // Fresh store with Root unavailable from row 1 must initialize LastAnchoredSequence=0 so 2x pin applies from genesis.
            var genesisRepo = new CappedAuditRepository(maxRows: 2);
            var offlineAnchor = new FlakyRootAnchor { Unavailable = true };
            var genesisRecorder = new AuditRecorder(genesisRepo, offlineAnchor, clock);
            var genesisHandlers = new AuditHandlers(genesisRepo, offlineAnchor, new SqliteFsmTransitionStore(location, clock));
            for (var i = 1; i <= 4; i++)
            {
                var r = await genesisRecorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, $"g{i}");
                Assert.True(r.IsSuccess && !r.Value);
            }

            Assert.Equal(0L, (await genesisRepo.GetStateAsync()).Value.LastAnchoredSequence);
            Assert.False(genesisRecorder.HasAnchorGap);
            await genesisRecorder.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture", true, "g5");
            Assert.True(genesisRecorder.HasAnchorGap);
            var genesisVerified = (await genesisHandlers.VerifyAsync(new VerifyAuditChainCommand())).Value;
            Assert.True(genesisVerified.AnchorGap);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task BackgroundHostsSurfaceAuditFailuresAndNetworkMonitorFailsClosedWithoutRestartingEngine()
    {
        var root = Directory.CreateTempSubdirectory("sb-m07-audit-");
        try
        {
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 14, 0, 0, 0, TimeSpan.Zero));
            var rootPath = root.FullName.StartsWith("/var/", StringComparison.Ordinal) ? "/private" + root.FullName : root.FullName;
            var location = new TestLocation(Path.Combine(rootPath, "switchboard-3.db"));
            var migrator = new StoreMigrator(location,
                [new PlatformStoreMigration(), new NetworkStoreMigration(), new MachineStoreMigration()], clock);
            Assert.True((await migrator.MigrateAsync()).IsSuccess);

            var transitions = new SqliteFsmTransitionStore(location, clock);
            var events = new CapturingEventHub();
            var failingAudit = new FailingSystemAuditRecorder();

            // 1. MachinePostureHost surfaces audit failure and publishes machine.audit.degraded on Protected -> Exposed regression.
            var scanCount = 0;
            var postureHost = new MachinePostureHost(
                (at, _, _) =>
                {
                    var exposeGatekeeper = ++scanCount > 1;
                    var verified = VerifiedVersions.Of("27", "27");
                    var readings = ProtectionFacts.All.Select(facts => facts.Tells switch
                    {
                        ReadingState.Version => PostureReading.Versioned(facts.Protection, DataVersion.Create("1.0").Value, "fixture", at, "v1"),
                        ReadingState.Members => PostureReading.OfMembers(facts.Protection, [AccountName.Create("admin").Value], "fixture", at, "admin"),
                        _ => PostureReading.Switched(
                            facts.Protection,
                            on: facts.Protection == Protection.Gatekeeper ? !exposeGatekeeper : facts.Sense == ProtectionSense.OnProtects,
                            "fixture", at, "reading").TakenOn(MacOSVersion.Create("27.2.1").Value, verified),
                    });
                    return ValueTask.FromResult(MachinePosture.From(at, readings));
                },
                transitions, events, clock, versionProvider: null, audit: failingAudit);

            Assert.True((await postureHost.ScanNowAsync(AccessPermission.Administer)).IsSuccess);
            var regressed = await postureHost.ScanNowAsync(AccessPermission.Administer);
            Assert.IsType<UnavailableError>(regressed.Error);
            Assert.Contains("machine.audit.degraded", events.Published);

            // 2. MachineTamperingHost surfaces audit failure and publishes machine.audit.degraded on drift.
            var watchedFile = Path.Combine(rootPath, "hosts");
            File.WriteAllText(watchedFile, "127.0.0.1 localhost\n");
            var resolverDir = Path.Combine(rootPath, "resolver");
            Directory.CreateDirectory(resolverDir);
            var ver = new StaticVersionProvider();
            var source = new NameResolutionSource(ver, watchedFile, resolverDir);
            var initialReading = await source.ReadAsync(clock.GetUtcNow(), CancellationToken.None);
            var initialInv = Inventory.From(initialReading.At, ver.ReadCurrentVersion(), [initialReading]);
            var baseline = MachineBaseline.Approve(initialInv, initialInv.Digest, "fixture", clock).Value.Baseline;
            var baselineRepo = new SqliteMachineBaselineRepository(location);
            Assert.True((await baselineRepo.SaveAsync(baseline)).IsSuccess);

            events.Published.Clear();
            var tamperingHost = new MachineTamperingHost([source], ver, baselineRepo,
                new StaticBaselineAnchor(baseline.ComputeAnchorDigest()), transitions, events, clock, audit: failingAudit);
            Assert.True((await tamperingHost.ScanNowAsync()).IsSuccess);

            File.WriteAllText(watchedFile, "127.0.0.1 tampered\n");
            var drifted = await tamperingHost.ScanNowAsync();
            Assert.IsType<UnavailableError>(drifted.Error);
            Assert.Contains("machine.audit.degraded", events.Published);

            // 3. NetworkMonitorHost fails closed: withholds RestartEngineAsync when audit append fails in Auto mode.
            var supervisor = new AuditFailClosedSupervisor();
            var obs = new StaticNetObs(clock);
            var policies = new SqliteRecoveryPolicyRepository(location);
            var policy = (await policies.LoadAsync()).Value ?? RecoveryPolicy.CreateDefault(clock);
            Assert.True(policy.ChangeMode(RecoveryMode.Auto, clock).IsSuccess);
            Assert.True((await policies.SaveAsync(policy)).IsSuccess);

            var monitor = new NetworkMonitorHost(policies, transitions, events, supervisor, obs, obs, obs, clock, audit: failingAudit);
            Assert.True((await monitor.InitializeAsync()).IsSuccess);
            supervisor.Phase = EnginePhase.Crashed;
            Assert.IsType<UnavailableError>((await monitor.PollHealthOnceAsync()).Error);

            Assert.Equal(0, supervisor.RestartCalls);
            Assert.Contains("network.audit.degraded", events.Published);

            // 4. Mode changes keep HealthPhase synchronized with RecoveryMode even when audit append fails.
            var offMonitor = new NetworkMonitorHost(policies, transitions, events, supervisor, obs, obs, obs, clock, audit: failingAudit);
            var offPolicy = (await policies.LoadAsync()).Value!;
            Assert.True(offPolicy.ChangeMode(RecoveryMode.Off, clock).IsSuccess);
            Assert.True((await policies.SaveAsync(offPolicy)).IsSuccess);
            Assert.True((await offMonitor.InitializeAsync()).IsSuccess);
            Assert.Equal(nameof(HealthPhase.Off), (await offMonitor.GetSnapshotAsync()).Value.HealthPhase);

            var watchFailedAudit = await offMonitor.ChangePolicyAsync(RecoveryMode.Watch, "uid:501", CancellationToken.None);
            Assert.IsType<UnavailableError>(watchFailedAudit.Error);
            var afterWatch = (await offMonitor.GetSnapshotAsync()).Value;
            Assert.Equal(RecoveryMode.Watch, afterWatch.Mode);
            Assert.Equal(nameof(HealthPhase.Probing), afterWatch.HealthPhase);

            var offFailedAudit = await offMonitor.ChangePolicyAsync(RecoveryMode.Off, "uid:501", CancellationToken.None);
            Assert.IsType<UnavailableError>(offFailedAudit.Error);
            var afterOff = (await offMonitor.GetSnapshotAsync()).Value;
            Assert.Equal(RecoveryMode.Off, afterOff.Mode);
            Assert.Equal(nameof(HealthPhase.Off), afterOff.HealthPhase);
            Assert.Empty(afterOff.Probes);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task DaemonAssetHandlerRefusesRuleProviderWithMissingGeodataBeforeForwardingToRoot()
    {
        var root = Directory.CreateTempSubdirectory("sb-h04-daemon-");
        try
        {
            var rootPath = root.FullName.StartsWith("/var/", StringComparison.Ordinal) ? "/private" + root.FullName : root.FullName;
            var clock = new AdvanceClock(new DateTimeOffset(2026, 12, 14, 0, 0, 0, TimeSpan.Zero));
            var supervisor = new AuditFailClosedSupervisor { Phase = EnginePhase.Stopped, ActiveRevision = 0 };
            var obs = new StaticNetObs(clock);
            var payload = "payload:\n  - \"GEOIP , CN\"\n  - \"GEOSITE , cn\"\n"u8.ToArray();
            var digest = Convert.ToHexStringLower(SHA256.HashData(payload));
            var fetcher = new StaticAssetFetcher(payload);

            var options = SwitchBoardRuntimeOptions.ForSandboxRoot(rootPath, clock);
            await using var runtime = SwitchBoardRuntime.CreateForTesting(options, new(
                Supervisor: supervisor,
                Fetcher: fetcher,
                Routes: obs,
                Interfaces: obs,
                Probe: obs,
                VersionProvider: new StaticVersionProvider(),
                PostureSources: [],
                WatchedSetSources: []));
            var init = await runtime.InitializeAsync();
            Assert.True(init.IsSuccess, init.IsFailure ? $"{init.Error.Code}: {init.Error.Message}" : null);

            var ctx = new ControlActionContext(
                new(ActorKind.LocalOperator, "uid:501", AccessPermission.Administer), "test", clock.GetUtcNow());
            var result = await runtime.Bus.SendAsync(new SyncProviderCommand(
                MaterializedAssetKind.RuleProvider,
                "geo",
                new Uri("https://rules.example.test/geo.yaml"),
                digest,
                ctx));

            var err = Assert.IsType<GeodataRequiredError>(result.Error);
            Assert.Contains(GeodataKind.CountryMmdb, err.MissingKinds);
            Assert.Contains(GeodataKind.GeoSite, err.MissingKinds);
            Assert.Equal(0, supervisor.InstallProviderCalls);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task RefusalLogPeriodicTimerFlushesSingleIsolatedRefusalWithoutSecondEvent()
    {
        var flushed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var log = new RefusalLog(TimeProvider.System, TimeSpan.FromMilliseconds(40),
            line => flushed.TrySetResult(line));

        log.Record(RefusalReason.InvalidHost);
        var line = await flushed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains("InvalidHost=1", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WatchedFilesDomainSeparationPreventsRegularFileFromCollidingWithSymlinkFingerprint()
    {
        var root = Directory.CreateTempSubdirectory("sb-m10-sep-");
        try
        {
            var basePath = root.FullName.StartsWith("/var/", StringComparison.Ordinal) ? "/private" + root.FullName : root.FullName;
            var daemons = Path.Combine(basePath, "daemons");
            var agents = Path.Combine(basePath, "agents");
            Directory.CreateDirectory(daemons);
            Directory.CreateDirectory(agents);
            var target = Path.Combine(basePath, "target.plist");
            File.WriteAllText(target, "target");

            // Craft a regular file whose content matches the old unseparated "symlink:<target>" encoding AND exact target bytes.
            File.WriteAllText(Path.Combine(daemons, "a-regular-prefix.plist"), "symlink:" + target);
            File.WriteAllText(Path.Combine(daemons, "b-regular-raw.plist"), target);
            File.CreateSymbolicLink(Path.Combine(daemons, "c-link.plist"), target);

            var source = new LaunchItemsSource(new StaticVersionProvider(), daemons, agents);
            var reading = await source.ReadAsync(new DateTimeOffset(2026, 12, 14, 0, 0, 0, TimeSpan.Zero), CancellationToken.None);
            Assert.True(reading.IsRead);

            var byId = reading.Members.ToDictionary(m => m.Identity.Value, m => m.Fingerprint.Value);
            Assert.NotEqual(byId["system-daemon/a-regular-prefix.plist"], byId["system-daemon/c-link.plist"]);
            Assert.NotEqual(byId["system-daemon/b-regular-raw.plist"], byId["system-daemon/c-link.plist"]);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    private sealed class TestLocation(string path) : IStorageLocation
    {
        public string StoreFilePath => path;
    }

    private sealed class AdvanceClock(DateTimeOffset utcNow) : TimeProvider
    {
        private DateTimeOffset _utcNow = utcNow;
        private long _ticks = Stopwatch.Frequency * 100;

        public override DateTimeOffset GetUtcNow() => _utcNow;
        public override long GetTimestamp() => _ticks;
        public override long TimestampFrequency => Stopwatch.Frequency;

        public void Advance(TimeSpan delta)
        {
            _utcNow += delta;
            _ticks += (long)(delta.TotalSeconds * Stopwatch.Frequency);
        }
    }

    private sealed class FlakyRootAnchor : IAuditAnchorPort
    {
        private readonly string _genesis = new('0', 64);
        public bool Unavailable { get; set; }
        public long Sequence { get; private set; }
        public string TipDigest { get; private set; } = new('0', 64);
        public List<long> AcceptedSequences { get; } = [];

        public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadTipAsync(CancellationToken cancellationToken = default) =>
            Unavailable
                ? ValueTask.FromResult<Result<(long Sequence, string DigestHex)?>>(new UnavailableError("Root down"))
                : ValueTask.FromResult(Result.Success<(long Sequence, string DigestHex)?>(
                    Sequence == 0 ? null : (Sequence, TipDigest)));

        public ValueTask<UnitResult> AdvanceTipAsync(long sequence, string previousDigestHex, string entryDigestHex,
            CancellationToken cancellationToken = default)
        {
            if (Unavailable)
            {
                return ValueTask.FromResult<UnitResult>(new UnavailableError("Root down"));
            }

            if (sequence != Sequence + 1)
            {
                return ValueTask.FromResult<UnitResult>(new ConflictError("Sequence gap"));
            }

            var expectedPrev = Sequence == 0 ? _genesis : TipDigest;
            if (previousDigestHex != expectedPrev)
            {
                return ValueTask.FromResult<UnitResult>(new SecurityViolationError("Digest mismatch"));
            }

            Sequence = sequence;
            TipDigest = entryDigestHex;
            AcceptedSequences.Add(sequence);
            return ValueTask.FromResult(UnitResult.Success());
        }
    }

    private sealed class MutableFeed : HttpMessageHandler
    {
        private byte[] _manifest = [];
        private byte[] _signature = [];

        public void Set(ECDsa key, DateTimeOffset now, string version, ReleaseChannel channel, long sequence)
        {
            var bundle = new BundleArtifactRecord(
                "osx-arm64", new('b', 64), new('c', 64), new('d', 64), new('e', 64), "v1.19.35", new('f', 64), new('1', 64), 2048);
            var artifact = new ChannelArtifactRecord(
                $"switchboard-{version}-osx-arm64.zip", 4096, new('a', 64),
                $"{PinnedReleaseTrust.DefaultDownloadUrlPrefix}v{version}/switchboard-{version}-osx-arm64.zip",
                bundle);
            var doc = new ChannelManifestDocument(2, version, channel, "1.0.0", now.AddMinutes(-5),
                sequence, now.AddHours(24), [artifact], "Notes");
            _manifest = JsonSerializer.SerializeToUtf8Bytes(doc, ReleaseJsonContext.Default.ChannelManifestDocument);
            _signature = ReleaseSignatureVerifier.SignManifestForTooling(_manifest, "active", key).Value;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var isSig = request.RequestUri?.AbsolutePath.EndsWith(".sig", StringComparison.Ordinal) == true;
            var payload = isSig ? _signature : _manifest;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payload) });
        }
    }

    private sealed class StaticRoutes(RouteSurveySnapshot snapshot) : IRouteSurveyGateway
    {
        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success<IReadOnlyList<string>>([.. snapshot.Routes.Select(r => r.Destination)]));

        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(
            int maxRoutes = 2048, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success(snapshot));
    }

    private sealed class FailingSystemAuditRecorder : ISystemAuditRecorder
    {
        public ValueTask<Result<bool>> RecordSystemEventAsync(ControlActionKind action, string target, bool succeeded,
            string? detail = null, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<bool>>(new UnavailableError("Synthetic audit database write failure."));
    }

    private sealed class CapturingEventHub : IEventStreamHub
    {
        public List<string> Published { get; } = [];
        public int ActiveSubscriberCount => 0;
        public void Publish(DaemonStreamEvent streamEvent) => Published.Add(streamEvent.EventKind);
        public Result<IAsyncEnumerable<DaemonStreamEvent>> Subscribe(AccessPermission permission, CancellationToken cancellationToken = default) =>
            new UnavailableError("Not used.");
    }

    private sealed class CappedAuditRepository(int maxRows) : IControlAuditRepository
    {
        private readonly List<ControlAuditEntry> _entries = [];
        private long _tipSequence;
        private AuditDigest _tipDigest = AuditDigest.Genesis;
        private long? _lastDroppedSequence;
        private AuditDigest? _lastDroppedDigest;
        private long? _lastAnchoredSequence;

        public ValueTask<Result<(long Sequence, AuditDigest Digest)>> GetTipAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success((_tipSequence, _tipDigest)));

        public ValueTask<Result<AuditStoreState>> GetStateAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success(new AuditStoreState(
                _tipSequence, _tipDigest, 0, _lastDroppedSequence, _lastDroppedDigest, _lastAnchoredSequence)));

        public ValueTask<UnitResult> AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken = default)
        {
            _entries.Add(entry);
            _tipSequence = entry.Sequence;
            _tipDigest = entry.EntryDigest;
            var hardCap = maxRows * 2;
            while (_entries.Count > hardCap)
            {
                var dropped = _entries[0];
                _entries.RemoveAt(0);
                _lastDroppedSequence = dropped.Sequence;
                _lastDroppedDigest = dropped.EntryDigest;
            }

            return ValueTask.FromResult(UnitResult.Success());
        }

        public ValueTask<UnitResult> RecordAnchoredSequenceAsync(long anchoredSequence, CancellationToken cancellationToken = default)
        {
            _lastAnchoredSequence = _lastAnchoredSequence is { } cur ? Math.Max(cur, anchoredSequence) : anchoredSequence;
            return ValueTask.FromResult(UnitResult.Success());
        }

        public ValueTask<Result<IReadOnlyList<ControlAuditEntry>>> QueryAsync(long afterSequence, int limit, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<IReadOnlyList<ControlAuditEntry>>>(_entries.Where(e => e.Sequence > afterSequence).Take(limit).ToArray());

        public async IAsyncEnumerable<Result<ControlAuditEntry>> StreamOrderedAsync(
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            foreach (var entry in _entries)
            {
                yield return entry;
            }

            await Task.CompletedTask;
        }

        public ValueTask<Result<int>> EnforceRetentionAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success(0));
    }

    private sealed class StaticVersionProvider : IRunningMacOsVersionProvider
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
    }

    private sealed class StaticBaselineAnchor(Fingerprint digest) : IBaselineAnchorGateway
    {
        public ValueTask<UnitResult> PinAsync(Fingerprint anchorDigest, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Scans cannot pin a baseline.");

        public ValueTask<Result<Fingerprint?>> ReadPinnedDigestAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success<Fingerprint?>(digest));

        public ValueTask<RootAnchorStatus> VerifyAsync(MachineBaseline baseline, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(digest == baseline.ComputeAnchorDigest() ? RootAnchorStatus.Matches : RootAnchorStatus.Mismatch);
    }

    private sealed class StaticNetObs(TimeProvider clock) : IDirectPathProbe, IRouteSurveyGateway, IPrimaryInterfaceObserver
    {
        public ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(TimeSpan timeout, CancellationToken ct) =>
            ValueTask.FromResult(Result.Success(ProbeOutcome.Up));
        public ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(CancellationToken ct) =>
            ValueTask.FromResult(Result.Success(new PrimaryInterfaceSnapshot(clock.GetUtcNow(), "en0", "wifi", true, [])));
        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(int maxRoutes, CancellationToken ct) =>
            ValueTask.FromResult(Result.Success(new RouteSurveySnapshot(clock.GetUtcNow(), "en0", false, [])));
        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private sealed class StaticAssetFetcher(byte[] payload) : IExternalAssetFetcher
    {
        public ValueTask<Result<byte[]>> FetchVerifiedAssetAsync(
            Uri sourceUri, string expectedSha256Hex, long maxBytes, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success(payload));

        public ValueTask<Result<IReadOnlySet<GeodataKind>>> GetInstalledGeodataAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<Result<IReadOnlySet<GeodataKind>>>(new HashSet<GeodataKind>());
    }

    private sealed class AuditFailClosedSupervisor : IRootSupervisorGateway
    {
        public EnginePhase Phase { get; set; } = EnginePhase.Running;
        public long ActiveRevision { get; set; } = 1;
        public int RestartCalls { get; private set; }
        public int InstallProviderCalls { get; private set; }

        public ValueTask<Result<SupervisorStatusSnapshot>> GetStatusAsync(CancellationToken ct) =>
            ValueTask.FromResult(Result.Success(new SupervisorStatusSnapshot(Phase,
                ActiveRevision > 0 ? ConfigRevisionPhase.Committed : ConfigRevisionPhase.Idle,
                GuardPhase.Open, ActiveRevision, 0, Phase == EnginePhase.Running ? 123 : null, 0, 1, 1, 0, null, null, null,
                EngineFaultKind.None, null, ActiveRevision > 0 ? ActiveRevision : null,
                ActiveRevision > 0 ? "Committed" : null, null)));
        public ValueTask<Result<string>> GetVersionAsync(CancellationToken ct) => ValueTask.FromResult(Result.Success("1.19.35"));
        public ValueTask<UnitResult> RestartEngineAsync(CancellationToken ct)
        {
            RestartCalls++;
            return ValueTask.FromResult(UnitResult.Success());
        }
        public ValueTask<UnitResult> ReloadEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> StartEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> StopEngineAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> UnsealIdempotentlyAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> RestoreSystemProxyAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<SupervisorSystemProxyRestoreResult>> RestoreSystemProxyDetailedAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<SupervisorStatusSnapshot>> SubmitRevisionAsync(long revision, long expectedActiveRevision,
            string digest, string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets, CancellationToken ct) => throw new NotSupportedException();
        public UnitResult ValidateRevisionTransportSize(string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets) => UnitResult.Success();
        public ValueTask<Result<SupervisorStatusSnapshot>> RollbackRevisionAsync(long? revision, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<IReadOnlyList<SupervisorGeodataEntry>>> GetGeodataStatusAsync(CancellationToken ct) =>
            ValueTask.FromResult(Result.Success<IReadOnlyList<SupervisorGeodataEntry>>([]));
        public ValueTask<UnitResult> InstallStagedGeodataAsync(GeodataKind kind, string path, string hash, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> InstallStagedProviderAsync(MaterializedAssetKind kind, string name, string path, string hash, CancellationToken ct)
        {
            InstallProviderCalls++;
            return ValueTask.FromResult(UnitResult.Success());
        }
        public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadAuditTipAnchorAsync(CancellationToken ct) =>
            ValueTask.FromResult(Result.Success<(long Sequence, string DigestHex)?>(null));
        public ValueTask<UnitResult> AdvanceAuditTipAnchorAsync(long seq, string previous, string digest, CancellationToken ct) =>
            ValueTask.FromResult(UnitResult.Success());
        public ValueTask<Result<string?>> ReadBaselineDigestAnchorAsync(CancellationToken ct) =>
            ValueTask.FromResult(Result.Success<string?>(null));
        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<LiveProxyGroupsSnapshot>> ListProxyGroupsDetailedAsync(CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout, CancellationToken ct) => throw new NotSupportedException();
    }
}
