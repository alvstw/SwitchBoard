using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Root.Storage;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;
using static SwitchBoard.Transport.IpcSocketKind;

namespace SwitchBoard.Root.Tests;

public sealed class RootSupervisorCoordinatorTests
{
    private static readonly RootJsonContext Json = RootJsonContext.Default;
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private static readonly string First = new('a', 64);
    private static readonly string Second = new('b', 64);

    [Fact]
    public async Task OnlyLocalCanApproveTheBaselineAndDaemonCanReadThePersistedApproval()
    {
        await using var rig = new Supervisor();
        var approval = new AnchorApproveBaselineDigestRequest(First);
        Refused(await rig.SendAsync(AnchorApproveBaselineDigest, approval, RootDaemon, RootLocal),
            ErrorCode.ProtocolViolation);
        Assert.False(File.Exists(rig.Layout.BaselineDigestPath));

        Ok(await rig.SendAsync(AnchorApproveBaselineDigest, approval, RootLocal));
        var expected = new BaselineDigestAnchor(1, First, "uid=501 pid=123", rig.Clock.GetUtcNow());
        Assert.Equal(expected, JsonSerializer.Deserialize(File.ReadAllBytes(rig.Layout.BaselineDigestPath),
            Json.BaselineDigestAnchor));
        Assert.Equal(expected, Read(await rig.SendAsync(AnchorReadBaselineDigest), Json.BaselineDigestAnchor));
    }

    [Fact]
    public async Task OnlyDaemonCanSubmitTheSameValidRevision()
    {
        await using var rig = new Supervisor();
        var rev1 = Revision(1);
        var request = rev1.Request;
        Refused(await rig.SendAsync(ConfigSubmitRevision, request, RootLocal, RootDaemon), ErrorCode.ProtocolViolation);
        Assert.Empty(rig.Runtime.Calls);
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(1)));
        await rig.CommitAsync(request);
        rig.AssertPointers(1, 1);
    }

    [Fact]
    public async Task AuditTipRequiresTheNextSequenceAndExactPreviousHashWithoutRewritingOnRefusal()
    {
        await using var rig = new Supervisor();
        Task<IpcResponseFrame> Advance(long sequence, string previous, string next) =>
            rig.SendAsync(AnchorAdvanceAuditTip, new AnchorAdvanceAuditTipRequest(sequence, previous, next));

        Ok(await Advance(1, new string('0', 64), First));
        Assert.Equal(new AuditTipAnchor(1, 1, First, rig.Clock.GetUtcNow()),
            Read(await rig.SendAsync(AnchorReadAuditTip), Json.AuditTipAnchor));
        Ok(await Advance(2, First, Second));
        var saved = File.ReadAllBytes(rig.Layout.AuditTipPath);
        var tip = new AuditTipAnchor(1, 2, Second, rig.Clock.GetUtcNow());
        Assert.Equal(tip, JsonSerializer.Deserialize(saved, Json.AuditTipAnchor));

        foreach (var sequence in new[] { 1, 2, 5 })
        {
            Refused(await Advance(sequence, Second, First), ErrorCode.Conflict);
            Assert.Equal(saved, File.ReadAllBytes(rig.Layout.AuditTipPath));
        }

        Refused(await Advance(3, First, First), ErrorCode.SecurityViolation);
        Assert.Equal(saved, File.ReadAllBytes(rig.Layout.AuditTipPath));
        Assert.Equal(tip, Read(await rig.SendAsync(AnchorReadAuditTip), Json.AuditTipAnchor));
    }

    [Fact]
    public async Task GenesisAuditTipRejectsArbitrarySequenceAndEmptyPreviousHashAndRootLocalUidZeroIsStrictlyScoped()
    {
        await using var rig = new Supervisor();
        Task<IpcResponseFrame> Advance(long sequence, string previous, string next) =>
            rig.SendAsync(AnchorAdvanceAuditTip, new AnchorAdvanceAuditTipRequest(sequence, previous, next));

        // M2: genesis must start at sequence 1 with exact 64-zero previous hash.
        Refused(await Advance(long.MaxValue, new string('0', 64), First), ErrorCode.Conflict);
        Refused(await Advance(2, new string('0', 64), First), ErrorCode.Conflict);
        Refused(await Advance(1, string.Empty, First), ErrorCode.InvalidValue);
        Refused(await Advance(1, First, Second), ErrorCode.SecurityViolation);
        Assert.False(File.Exists(rig.Layout.AuditTipPath));

        // M5: uid == 0 on RootLocal may call only RootGetStatus and GuardUnseal (never baseline approval or rollback).
        var rootPeer = new PeerIdentity(0, 1);
        var okStatus = await rig.Coordinator.HandleRequestAsync(new UdsRequestContext(
            RootLocal, rootPeer, new IpcRequestFrame(1, RootGetStatus, "uid0-status", "{}")));
        Ok(okStatus);
        var okUnseal = await rig.Coordinator.HandleRequestAsync(new UdsRequestContext(
            RootLocal, rootPeer, new IpcRequestFrame(1, GuardUnseal, "uid0-unseal", "{}")));
        Ok(okUnseal);

        var forbiddenCommands = new (IpcCommandKind Kind, string Payload)[]
        {
            (AnchorApproveBaselineDigest, $$"""{"digestSha256Hex":"{{First}}"}"""),
            (ConfigRollback, """{"targetRevision":1,"expectedActiveRevision":1}"""),
            (EngineRestart, "{}"),
            (EngineStop, "{}"),
        };
        foreach (var (kind, payload) in forbiddenCommands)
        {
            var denied = await rig.Coordinator.HandleRequestAsync(new UdsRequestContext(
                RootLocal, rootPeer, new IpcRequestFrame(1, kind, $"uid0-{kind}", payload)));
            Refused(denied, ErrorCode.Forbidden);
        }
    }

    [Fact]
    public async Task GuardAndDnsPrecedeVerifiedStartAndReloadPreservesTheChildUntilRestartAndStop()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        Ok(await rig.SendAsync(EngineStop));
        Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
        var runtime = rig.Runtime;
        runtime.Calls.Clear();

        Ok(await rig.SendAsync(EngineStart));
        var running = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Running, running.EnginePhase);
        Assert.Equal(GuardPhase.GuardTunnelActive, running.GuardPhase);
        Assert.Equal(1, running.ActiveRevision);
        Assert.Equal(runtime.Pid, running.Pid);
        Assert.True(running.Pid > 0);
        Assert.Equal(["tunnel", "dns:198.18.0.2", "verify", "start", "version", "tun-device", "verify-tun:utun43=198.18.0.1", "split-routes:utun43"], runtime.Calls);

        Ok(await rig.SendAsync(EngineReload));
        var reloaded = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Running, reloaded.EnginePhase);
        Assert.Equal(running.Pid, reloaded.Pid);
        Assert.Equal(running.EngineGeneration, reloaded.EngineGeneration);
        Assert.Equal(rig.Layout.ActiveConfigPath, runtime.ReloadedPath);

        runtime.Calls.Clear();
        Ok(await rig.SendAsync(EngineRestart));
        var restarted = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Running, restarted.EnginePhase);
        Assert.NotEqual(running.Pid, restarted.Pid);
        Assert.Equal(running.EngineGeneration + 1, restarted.EngineGeneration);
        Assert.Equal(["remove-split-routes", "term", "verify", "start", "version", "tun-device", "verify-tun:utun43=198.18.0.1", "split-routes:utun43"], runtime.Calls);

        Ok(await rig.SendAsync(EngineStop));
        var stopped = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Stopped, stopped.EnginePhase);
        Assert.Null(stopped.Pid);
        Assert.Null(runtime.Pid);
        Assert.Equal(1, stopped.ActiveRevision);
    }

    [Fact]
    public async Task MismatchedObservedBinaryDigestFaultsBeforeLaunchingAChild()
    {
        await using var rig = new Supervisor();
        rig.Runtime.ObservedDigest = Second;
        Refused(await rig.SendAsync(EngineStart), ErrorCode.SecurityViolation);
        var status = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Faulted, status.EnginePhase);
        Assert.Equal(EngineFaultKind.BinaryIntegrityFault, status.FaultKind);
        Assert.Null(status.Pid);
        Assert.DoesNotContain("start", rig.Runtime.Calls);
    }

    [Fact]
    public async Task NonDrainingGuardCannotMakeTheEngineReady()
    {
        await using var rig = new Supervisor();
        rig.Runtime.Draining = false;
        Refused(await rig.SendAsync(ConfigSubmitRevision, Revision(1).Request), ErrorCode.Unavailable);
        Assert.True(rig.Runtime.Tunnel?.Disposed);
        Assert.Null(rig.Runtime.Dns);
        Assert.DoesNotContain("start", rig.Runtime.Calls);
        Assert.Equal(EnginePhase.Stopped, (await rig.StatusAsync()).EnginePhase);
    }

    [Fact]
    public async Task InvalidCanonicalSnapshotDigestMismatchOrSecretErrorsNeverReachOfflineValidation()
    {
        await using var rig = new Supervisor();
        var rev1 = Revision(1);
        await rig.CommitAsync(rev1.Request);
        rig.Runtime.Calls.Clear();

        // 1. Invalid / unmapped canonical JSON rejected before offline validation.
        var badSnapshot = rev1.Request with { Revision = 2, ExpectedActiveRevision = 1, CanonicalSnapshotJson = "{\"external-controller\":\"0.0.0.0:9090\"}" };
        Refused(await rig.SendAsync(ConfigSubmitRevision, badSnapshot), ErrorCode.ValidationFailed);

        // 2. Digest mismatch rejected as SecurityViolation.
        var rev2 = Revision(2);
        var badDigest = rev2.Request with { ContentDigest = Second };
        Refused(await rig.SendAsync(ConfigSubmitRevision, badDigest), ErrorCode.SecurityViolation);

        // 3. Missing required exit secret rejected before offline validation.
        var withSecret = RevisionWithExitSecret(2);
        var missingSecret = withSecret.Request with { ResolvedSecrets = null };
        Refused(await rig.SendAsync(ConfigSubmitRevision, missingSecret), ErrorCode.ValidationFailed);

        // 4. Extraneous unreferenced secret rejected as SecurityViolation.
        var extraSecret = rev2.Request with { ResolvedSecrets = new Dictionary<Guid, string> { [Guid.CreateVersion7(DateTimeOffset.UnixEpoch)] = "unused-secret" } };
        Refused(await rig.SendAsync(ConfigSubmitRevision, extraSecret), ErrorCode.SecurityViolation);

        Assert.Empty(rig.Runtime.Calls);
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(2)));
        rig.AssertPointers(1, 1);
        Assert.Equal(rev1.ExpectedYaml, File.ReadAllText(rig.Layout.ActiveConfigPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyLiveHealthAcrossFifteenMonotonicSecondsCommitsTheStagedRevision(bool restart)
    {
        await using var rig = new Supervisor();
        var rev1 = Revision(1);
        await rig.CommitAsync(rev1.Request);
        var previous = await rig.StatusAsync();
        var runtime = rig.Runtime;
        runtime.Calls.Clear();
        runtime.BlockValidation = true;
        var rev2 = Revision(2, restart);
        var request = rev2.Request;
        var submit = rig.SendAsync(ConfigSubmitRevision, request);
        await runtime.Validating.Task.WaitAsync(Deadline);
        rig.AssertPointers(1, 1);
        Assert.Equal(["verify", "validate"], runtime.Calls);
        Assert.Equal(rig.Layout.RevisionConfigPath(2), runtime.ValidatedPath);
        Assert.Equal(rev2.ExpectedYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(2)));
        Assert.Equal(request.ContentDigest, File.ReadAllText(Path.Combine(rig.Layout.RevisionDir(2), "sha256")));
        Assert.Equal(request.CanonicalSnapshotJson, File.ReadAllText(rig.Layout.RevisionSnapshotPath(2)));
        runtime.ReleaseValidation.TrySetResult();

        await rig.WaitForWindowAsync(submit);
        rig.AssertPointers(2, 1);
        var applying = await rig.StatusAsync();
        Assert.Equal(ConfigRevisionPhase.Verifying, applying.RevisionPhase);
        Assert.Equal(1, applying.ActiveRevision);
        Assert.Equal(2, applying.InFlightRevision);
        Assert.Equal("Pending", applying.LastOutcome?.LastOutcome);
        if (restart)
        {
            Assert.NotEqual(previous.Pid, applying.Pid);
            Assert.Equal(["verify", "validate", "remove-split-routes", "term", "verify", "start", "version", "tun-device", "verify-tun:utun43=198.18.0.1", "split-routes:utun43", "version"], runtime.Calls);
        }
        else
        {
            Assert.Equal(previous.Pid, applying.Pid);
            Assert.Equal(["verify", "validate", "verify-assets", "reload", "tun-device", "verify-tun:utun43=198.18.0.1", "version"], runtime.Calls);
        }

        var checks = runtime.VersionChecks;
        rig.Clock.Advance(Window - TimeSpan.FromMilliseconds(1));
        Assert.False(submit.IsCompleted);
        Assert.Equal(ConfigRevisionPhase.Verifying, (await rig.StatusAsync()).RevisionPhase);
        rig.AssertPointers(2, 1);
        rig.Clock.Advance(TimeSpan.FromMilliseconds(1));
        Ok(await submit);
        Assert.Equal(checks + 1, runtime.VersionChecks);
        rig.AssertPointers(2, 2);
        var committed = await rig.StatusAsync();
        Assert.Equal(ConfigRevisionPhase.Committed, committed.RevisionPhase);
        Assert.Equal(2, committed.ActiveRevision);
        Assert.Equal(1, committed.PreviousGoodRevision);
        Assert.Null(committed.InFlightRevision);
        Assert.Equal("Committed", committed.LastOutcome?.LastOutcome);
        Assert.Equal(rev1.ExpectedYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(1)));
    }

    [Fact]
    public async Task FailedFinalHealthCheckRestoresAndRevalidatesTheLastCommittedRevision()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(2).Request);
        await rig.WaitForWindowAsync(submit);
        rig.AssertPointers(2, 1);
        rig.Runtime.FailNextVersion = true;
        rig.Clock.Advance(Window);
        Refused(await submit, ErrorCode.ValidationFailed);
        await rig.AssertRolledBackAsync();
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(2)));
    }

    [Fact]
    public async Task LocalRollbackRestoresPreviousGoodAndCannotOverwriteARetainedRevision()
    {
        await using var rig = new Supervisor();
        var rev1 = Revision(1);
        var rev2 = Revision(2);
        await rig.CommitAsync(rev1.Request);
        await rig.CommitAsync(rev2.Request);
        rig.AssertPointers(2, 2);
        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(), RootLocal));
        await rig.AssertRolledBackAsync();
        var replacement = Revision(2, restart: true).Request;
        Refused(await rig.SendAsync(ConfigSubmitRevision, replacement), ErrorCode.Conflict);
        Assert.Equal(rev2.ExpectedYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(2)));
        rig.AssertPointers(1, 1);
    }

    [Fact]
    public async Task PruningRetainsTwentyRevisionsIncludingTheActiveAndPreviousGoodSelections()
    {
        await using var rig = new Supervisor();
        var rev21 = Revision(21);
        for (var revision = 1; revision <= 22; revision++)
        {
            await rig.CommitAsync(Revision(revision).Request);
        }

        var status = await rig.StatusAsync();
        Assert.Equal(22, status.ActiveRevision);
        Assert.Equal(21, status.PreviousGoodRevision);
        rig.AssertPointers(22, 22);
        Assert.Equal(Enumerable.Range(3, 20).Select(n => rig.Layout.RevisionDir(n)).Order(),
            Directory.GetDirectories(rig.Layout.RevisionsDir).Order());
        Assert.Equal(rev21.ExpectedYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(21)));

        // Force previous-good outside the newest twenty so a simple numeric cutoff would lose it.
        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(3), RootLocal));
        await rig.CommitAsync(Revision(23).Request with { ExpectedActiveRevision = 3 });
        Assert.Equal(3, (await rig.StatusAsync()).PreviousGoodRevision);
        rig.AssertPointers(23, 23);
        Assert.Equal(Enumerable.Range(5, 19).Prepend(3).Select(n => rig.Layout.RevisionDir(n)).Order(),
            Directory.GetDirectories(rig.Layout.RevisionsDir).Order());
    }

    [Fact]
    public async Task LocalStatusAndEmergencyUnsealPreemptBlockedDaemonValidationAndFenceItsContinuation()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        var runtime = rig.Runtime;
        var tunnel = Assert.IsType<TunnelHandle>(runtime.Tunnel);
        var dns = Assert.IsType<DnsHandle>(runtime.Dns);
        Assert.True(tunnel.IsDraining);
        Assert.False(dns.Disposed);
        var restoresBefore = runtime.RestoreCount;
        runtime.BlockValidation = true;
        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(2).Request);
        try
        {
            await runtime.Validating.Task.WaitAsync(Deadline);
            var bound = TimeSpan.FromMilliseconds(150);
            var blocked = await rig.StatusAsync().WaitAsync(bound);
            Assert.Equal(ConfigRevisionPhase.Validating, blocked.RevisionPhase);
            Assert.Equal(GuardPhase.GuardTunnelActive, blocked.GuardPhase);

            var started = Stopwatch.GetTimestamp();
            Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal).WaitAsync(bound));
            Assert.True(Stopwatch.GetElapsedTime(started) < bound);
            Assert.True(tunnel.Disposed);
            Assert.True(dns.Disposed);
            Assert.Equal(restoresBefore + 1, runtime.RestoreCount);
            Assert.False(runtime.ProxyApplied);
            var unsealed = await rig.StatusAsync().WaitAsync(bound);
            Assert.Equal(GuardPhase.Open, unsealed.GuardPhase);
            Assert.Equal(ConfigRevisionPhase.Validating, unsealed.RevisionPhase);
            Assert.False(submit.IsCompleted);
        }
        finally
        {
            runtime.ReleaseValidation.TrySetResult();
        }

        Refused(await submit, ErrorCode.Conflict);
        Assert.Equal(GuardPhase.Open, (await rig.StatusAsync()).GuardPhase);
        rig.AssertPointers(1, 1);
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(2)));
    }

    [Fact]
    public async Task GeodataStatusReportsTheVerifiedSnapshotAndAMismatchOrCorruptPayloadCannotReplaceIt()
    {
        await using var rig = new Supervisor();
        var corrupt = "synthetic geodata"u8.ToArray();
        Refused(await rig.SendAsync(GeodataInstallStaged,
            new GeodataInstallStagedRequest(GeodataKind.GeoIp, rig.Stage(corrupt), Digest(corrupt))),
            ErrorCode.SecurityViolation);

        var bytes = ValidGeoIpDatBytes();
        var source = rig.Stage(bytes);
        var request = new GeodataInstallStagedRequest(GeodataKind.GeoIp, source, Digest(bytes));
        Ok(await rig.SendAsync(GeodataInstallStaged, request));
        rig.Stage("different contents"u8);
        Refused(await rig.SendAsync(GeodataInstallStaged, request), ErrorCode.SecurityViolation);
        var path = Path.Combine(rig.Layout.EngineGeodataDir, "geoip.dat");
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.False(File.Exists(path + ".prev"));
        var status = Read(await rig.SendAsync(GeodataGetStatus), Json.GeodataStatusResponse);
        Assert.Equal(new GeodataStatusEntry(GeodataKind.GeoIp, bytes.Length, Digest(bytes)), Assert.Single(status.Entries));
    }

    [Theory]
    [InlineData("proxy", "proxies:\n  - name: example.invalid\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\n")]
    [InlineData("rule", "payload:\n  - example.invalid\n")]
    public async Task ProviderPromotionChecksTheDigestAndInstallsOnlyIntoTheChosenKind(string kind, string text)
    {
        await using var rig = new Supervisor();
        var bytes = Encoding.UTF8.GetBytes(text);
        var request = new ProviderInstallStagedRequest(kind, "sample.yaml", rig.Stage(bytes), Digest(bytes));
        Ok(await rig.SendAsync(ProviderInstallStaged, request));
        var path = Path.Combine(rig.Layout.EngineProvidersDir, kind, "sample.yaml");
        Assert.Equal(bytes, File.ReadAllBytes(path));
        rig.Stage("different contents"u8);
        Refused(await rig.SendAsync(ProviderInstallStaged, request), ErrorCode.SecurityViolation);
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.False(File.Exists(path + ".prev"));
    }

    [Theory]
    [InlineData("other", "sample.yaml")]
    [InlineData("proxy", "../escape.yaml")]
    [InlineData("rule", "../escape.yaml")]
    public async Task ProviderRejectsUnknownKindsAndTraversalBeforeInstallingAnything(string kind, string name)
    {
        await using var rig = new Supervisor();
        var bytes = "payload:\n  - example.invalid\n"u8.ToArray();
        var request = new ProviderInstallStagedRequest(kind, name, rig.Stage(bytes), Digest(bytes));
        Refused(await rig.SendAsync(ProviderInstallStaged, request), ErrorCode.InvalidValue);
        Assert.False(Directory.Exists(rig.Layout.EngineProvidersDir));
    }

    [Fact]
    public async Task DaemonControllerCommandsRelayOnlyTheTypedArgumentsAndAnswers()
    {
        await using var rig = new Supervisor();
        var version = Read(await rig.SendAsync(EngineControllerGetVersion), Json.EngineControllerVersionResponse);
        Assert.Equal("1.19.0", version.Version);
        var proxies = Read(await rig.SendAsync(EngineControllerListProxies), Json.EngineControllerProxiesResponse);
        var group = Assert.Single(proxies.Groups);
        Assert.Equal("office", group.Key);
        Assert.Equal(["east", "west"], group.Value);
        Ok(await rig.SendAsync(EngineControllerSelectProxy, new EngineControllerSelectProxyRequest("office", "west")));
        Assert.Equal(("office", "west"), rig.Runtime.Selection);
        var request = new EngineControllerTestDelayRequest("west", "https://example.invalid/health", 1500);
        var delay = Read(await rig.SendAsync(EngineControllerTestDelay, request), Json.EngineControllerDelayResponse);
        Assert.Equal(42, delay.DelayMilliseconds);
        Assert.Equal(("west", "https://example.invalid/health", TimeSpan.FromMilliseconds(1500)), rig.Runtime.Probe);
    }

    [Theory]
    [InlineData(EngineControllerGetVersion)]
    [InlineData(EngineControllerListProxies)]
    [InlineData(EngineControllerSelectProxy)]
    [InlineData(EngineControllerTestDelay)]
    public async Task ControllerFailuresCannotDiscloseAdapterMessagesOrDetails(IpcCommandKind command)
    {
        await using var rig = new Supervisor();
        rig.Runtime.FailController = true;
        object? request = command switch
        {
            EngineControllerSelectProxy => new EngineControllerSelectProxyRequest("office", "west"),
            EngineControllerTestDelay => new EngineControllerTestDelayRequest("west", "https://example.invalid/", 1000),
            _ => null,
        };
        var response = await rig.SendAsync(command, request);
        Refused(response, ErrorCode.Unavailable);
        Assert.Equal(new IpcErrorDto(ErrorCode.Unavailable, "Operation could not be verified."), response.Error);
    }

    [Fact]
    public async Task GuardTunnelApplyInstallsExactSixteenSplitRoutesAndRemovesOnStopAndUnseal()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);

        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        Assert.Equal(1, tunnel.InstallCount);
        Assert.Equal("utun43", tunnel.InstalledEngineInterface);
        Assert.Equal(
            GuardRoutePolicy.DefaultEngineIpv4Routes.Select(static r => r.Value).ToArray(),
            tunnel.InstalledEngineRoutes.Select(static r => r.Cidr).ToArray());
        Assert.Null(tunnel.InstalledIpv4Gateway);
        Assert.Null(tunnel.InstalledIpv6Gateway);
        Assert.DoesNotContain("gateways", rig.Runtime.Calls);

        var removesBeforeStop = tunnel.RemoveCount;
        Ok(await rig.SendAsync(EngineStop));
        Assert.True(tunnel.RemoveCount > removesBeforeStop);

        Ok(await rig.SendAsync(EngineStart));
        Assert.Equal(2, tunnel.InstallCount);

        Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
        Assert.True(tunnel.Disposed);
    }

    [Fact]
    public async Task GuardTunnelApplyRetriesTransientTunnelReadinessBeforeInstallingSplitRoutes()
    {
        await using var rig = new Supervisor();
        rig.Runtime.TransientTunnelDeviceMisses = 2;

        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(1).Request);
        // Advance monotonic clock past two 100ms startup retries so the 3rd probe succeeds.
        for (var i = 0; i < 200 && !rig.Clock.WindowArmed.Task.IsCompleted && !submit.IsCompleted; i++)
        {
            if (rig.Clock.HasPendingTimers)
            {
                rig.Clock.Advance(TimeSpan.FromMilliseconds(100));
            }

            await Task.Delay(10);
        }

        await rig.WaitForWindowAsync(submit);
        rig.Clock.Advance(Window);
        Ok(await submit);

        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        Assert.Equal(1, tunnel.InstallCount);
        Assert.Equal(3, rig.Runtime.Calls.Count(static c => c == "tun-device"));
    }

    [Fact]
    public async Task GuardTunnelApplyWithUserExclusionsQueriesPrimaryGatewaysAndPassesThemToSplitRoutes()
    {
        await using var rig = new Supervisor();
        var rev = RevisionWithUserExclusions(1, ["10.0.0.0/8"]);
        await rig.CommitAsync(rev.Request);

        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        Assert.Contains("gateways", rig.Runtime.Calls);
        Assert.Equal("192.0.2.1", tunnel.InstalledIpv4Gateway);
        Assert.Contains("10.0.0.0/8", tunnel.InstalledExcludeRoutes.Select(static r => r.Cidr));
    }

    [Theory]
    [InlineData("utun42", false)]
    [InlineData("utun43", true)]
    public async Task GuardTunnelApplyFailsClosedOnSpoofedOrKernelRejectedEngineTunnel(string reportedDevice, bool failKernelVerify)
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);

        rig.Runtime.TunnelDevice = reportedDevice;
        rig.Runtime.FailVerifyTunnelInterface = failKernelVerify;

        var rev2 = Revision(2, restart: true);
        var response = await rig.SendAsync(ConfigSubmitRevision, rev2.Request);
        Refused(response, ErrorCode.Unavailable);

        // Clean rollback back to revision 1 must restore working split routes once valid device is restored.
        // Because reportedDevice / failKernelVerify remained faulty during rollback too, RollbackFailed holds guard closed.
        var status = await rig.StatusAsync();
        Assert.Equal(1, status.ActiveRevision);
        Assert.Equal(ConfigRevisionPhase.RollbackFailed, status.RevisionPhase);
        Assert.Equal(GuardPhase.HoldingOnFault, status.GuardPhase);
        rig.AssertPointers(1, 1);
    }

    [Fact]
    public async Task PlanTransitionGuardTunnelToSystemProxyAndRollbackReconcilesGuardAndSystemProxyAtomically()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);
        Assert.False(rig.Runtime.ProxyApplied);

        var sysProxyRev = SystemProxyRevision(2, expectedActiveRevision: 1);
        await rig.CommitAsync(sysProxyRev.Request);
        var afterProxy = await rig.StatusAsync();
        Assert.Equal(2, afterProxy.ActiveRevision);
        Assert.Equal(GuardPhase.Open, afterProxy.GuardPhase);
        Assert.True(rig.Runtime.ProxyApplied);
        Assert.Null(rig.Runtime.Tunnel?.IsDraining == true ? rig.Runtime.Tunnel : null);

        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(1), RootLocal));
        var rolledBack = await rig.StatusAsync();
        Assert.Equal(1, rolledBack.ActiveRevision);
        Assert.Equal(GuardPhase.GuardTunnelActive, rolledBack.GuardPhase);
        Assert.False(rig.Runtime.ProxyApplied);
        var restoredTunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        Assert.True(restoredTunnel.IsDraining);
        Assert.Equal(1, restoredTunnel.InstallCount);
    }

    [Fact]
    public async Task ProviderPromotionRejectsHostilePayloadsAndDisallowedExtensionsWithoutMutatingDestination()
    {
        await using var rig = new Supervisor();
        var good = Encoding.UTF8.GetBytes("proxies:\n  - name: good\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\n");
        Ok(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("proxy", "sub.yaml", rig.Stage(good), Digest(good))));
        var installedPath = Path.Combine(rig.Layout.EngineProvidersDir, "proxy", "sub.yaml");

        var hostilePrivateKey = Encoding.UTF8.GetBytes(
            "proxies:\n  - name: evil\n    type: trojan\n    server: 198.51.100.1\n    port: 443\n    private-key: \"/etc/passwd\"\n");
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("proxy", "sub.yaml", rig.Stage(hostilePrivateKey), Digest(hostilePrivateKey))),
            ErrorCode.SecurityViolation);

        var wrongExtension = "payload:\n  - example.invalid\n"u8.ToArray();
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("proxy", "sub.txt", rig.Stage(wrongExtension), Digest(wrongExtension))),
            ErrorCode.InvalidValue);

        var badMrs = new byte[] { 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01 };
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "bad.mrs", rig.Stage(badMrs), Digest(badMrs))),
            ErrorCode.InvalidValue);

        Assert.Equal(good, File.ReadAllBytes(installedPath));
        Assert.False(File.Exists(installedPath + ".prev"));
        Assert.False(File.Exists(Path.Combine(rig.Layout.EngineProvidersDir, "proxy", "sub.txt")));
        Assert.False(File.Exists(Path.Combine(rig.Layout.EngineProvidersDir, "rule", "bad.mrs")));
    }

    [Fact]
    public async Task OutOfBandGuardAndSystemProxyMutatingVerbsAreForbiddenOnBothSockets()
    {
        await using var rig = new Supervisor();
        var daemonPeer = new PeerIdentity(502, 456);
        var localPeer = new PeerIdentity(501, 123);

        foreach (var kind in new[] { GuardSetConfig, SystemProxyApply })
        {
            var deniedDaemon = await rig.Coordinator.HandleRequestAsync(new UdsRequestContext(
                RootDaemon, daemonPeer, new IpcRequestFrame(1, kind, $"d-{kind}", "{}")));
            Refused(deniedDaemon, ErrorCode.Forbidden);

            var deniedLocal = await rig.Coordinator.HandleRequestAsync(new UdsRequestContext(
                RootLocal, localPeer, new IpcRequestFrame(1, kind, $"l-{kind}", "{}")));
            Refused(deniedLocal, ErrorCode.Forbidden);
        }
    }

    [Fact]
    public async Task ConsecutiveSystemProxyRevisionsAndRollbackRetirePriorJournalAndPreservePreSwitchBoardPreferences()
    {
        var backend = new FakeProxyBackend();
        var wifi = new ProxyService("office", "wifi");
        backend.Services[wifi] = new ProxySettings(new()
        {
            ["HTTPEnable"] = new(Number: 0),
            ["HTTPProxy"] = new(Text: "orig.example.invalid"),
            ["HTTPPort"] = new(Number: 3128),
            ["ExceptionsList"] = new(Strings: []),
        });

        await using var rig = new Supervisor(proxyBackend: backend);
        var rev1 = SystemProxyRevision(1, expectedActiveRevision: 0, proxyPort: 7890);
        await rig.CommitAsync(rev1.Request);
        Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);
        Assert.Equal(7890, backend.Services[wifi]!.Values["SOCKSPort"].Number);

        // Successive SystemProxy revision with a different port must cleanly retire rev 1's journal first.
        var rev2 = SystemProxyRevision(2, expectedActiveRevision: 1, proxyPort: 7891);
        await rig.CommitAsync(rev2.Request);
        Assert.Equal(7891, backend.Services[wifi]!.Values["HTTPPort"].Number);
        Assert.Equal(7891, backend.Services[wifi]!.Values["SOCKSPort"].Number);

        // Hot-reload revision with identical SystemProxyPlan must skip rewriting SCPreferences.
        var commitsBeforeNoop = backend.Commits;
        var rev3 = SystemProxyRevision(3, expectedActiveRevision: 2, proxyPort: 7891, keepAliveOffset: 10);
        await rig.CommitAsync(rev3.Request);
        Assert.Equal(commitsBeforeNoop, backend.Commits);

        // Rollback to rev 1 must cleanly transition back to port 7890 without tripping the single-journal guard.
        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(1), RootLocal));
        Assert.Equal(1, (await rig.StatusAsync()).ActiveRevision);
        Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);

        // Unseal must restore the exact pre-SwitchBoard preferences captured before rev 1.
        Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
        Assert.Equal(0, backend.Services[wifi]!.Values["HTTPEnable"].Number);
        Assert.Equal("orig.example.invalid", backend.Services[wifi]!.Values["HTTPProxy"].Text);
        Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
        Assert.False(backend.Services[wifi]!.Values.ContainsKey("SOCKSPort"));
        Assert.False(rig.Files.Exists(SystemProxyReconciler.JournalPath));
    }

    [Fact]
    public async Task ColdRestartRecoveryRestoresCommittedSystemProxyAndGuardTunnelPoliciesBeforeEngineStart()
    {
        var sharedRoot = "/tmp/sb-rec-" + Guid.NewGuid().ToString("N")[..12];
        try
        {
            // Part 1: Committed SystemProxy revision survives cold restart without opening a guard tunnel.
            await using (var first = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false))
            {
                await first.CommitAsync(SystemProxyRevision(1, expectedActiveRevision: 0, proxyPort: 7892).Request);
                Assert.True(first.Runtime.ProxyApplied);
            }

            await using (var recovered = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false))
            {
                var beforeStart = await recovered.StatusAsync();
                Assert.Equal(1, beforeStart.ActiveRevision);
                Assert.Equal(GuardPhase.Open, beforeStart.GuardPhase);

                Ok(await recovered.SendAsync(EngineStart));
                var afterStart = await recovered.StatusAsync();
                Assert.Equal(EnginePhase.Running, afterStart.EnginePhase);
                Assert.Equal(GuardPhase.Open, afterStart.GuardPhase);
                Assert.Null(recovered.Runtime.Tunnel);
                Assert.True(recovered.Runtime.ProxyApplied);
                Assert.Equal(7892, recovered.Runtime.AppliedHttpPort);
                Assert.Contains(recovered.Runtime.Calls, static c => c.StartsWith("verify-listeners:", StringComparison.Ordinal));
            }
        }
        finally
        {
            if (Directory.Exists(sharedRoot))
            {
                Directory.Delete(sharedRoot, recursive: true);
            }
        }

        // Part 2: Committed GuardTunnel revision survives cold restart and re-arms utunG, DNS, and split routes on EngineStart.
        var guardRoot = "/tmp/sb-recg-" + Guid.NewGuid().ToString("N")[..12];
        try
        {
            await using (var first = new Supervisor(rootPrefix: guardRoot, deleteOnDispose: false))
            {
                await first.CommitAsync(Revision(1).Request);
                Assert.Equal(GuardPhase.GuardTunnelActive, (await first.StatusAsync()).GuardPhase);
            }

            await using (var recovered = new Supervisor(rootPrefix: guardRoot, deleteOnDispose: false))
            {
                Ok(await recovered.SendAsync(EngineStart));
                var status = await recovered.StatusAsync();
                Assert.Equal(EnginePhase.Running, status.EnginePhase);
                Assert.Equal(GuardPhase.GuardTunnelActive, status.GuardPhase);
                var tunnel = Assert.IsType<TunnelHandle>(recovered.Runtime.Tunnel);
                Assert.Equal("utun43", tunnel.InstalledEngineInterface);
                Assert.Equal(1, tunnel.InstallCount);
                Assert.NotNull(recovered.Runtime.Dns);
                Assert.False(recovered.Runtime.ProxyApplied);
            }
        }
        finally
        {
            if (Directory.Exists(guardRoot))
            {
                Directory.Delete(guardRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task SystemProxyCommitVerifiesEngineListenersAndFailsClosedBeforeMutatingPreferences()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);

        // Permanent listener failure must roll back cleanly without ever calling ApplySystemProxy.
        rig.Runtime.FailVerifyProxyListeners = true;
        var failedSubmit = rig.SendAsync(ConfigSubmitRevision, SystemProxyRevision(2, expectedActiveRevision: 1, proxyPort: 7895).Request);
        for (var i = 0; i < 40 && !failedSubmit.IsCompleted; i++)
        {
            await Task.Delay(10);
            rig.Clock.Advance(TimeSpan.FromMilliseconds(500));
        }

        Refused(await failedSubmit, ErrorCode.Unavailable);
        Assert.Equal(0, rig.Runtime.ApplyCount);
        Assert.False(rig.Runtime.ProxyApplied);
        var rolledBack = await rig.StatusAsync();
        Assert.Equal(1, rolledBack.ActiveRevision);
        Assert.Equal(GuardPhase.GuardTunnelActive, rolledBack.GuardPhase);

        // Transient listener startup misses must retry and commit once the listener comes up.
        rig.Runtime.FailVerifyProxyListeners = false;
        rig.Runtime.TransientListenerMisses = 2;
        rig.Runtime.Calls.Clear();
        var retrySubmit = rig.SendAsync(ConfigSubmitRevision, SystemProxyRevision(3, expectedActiveRevision: 1, proxyPort: 7895).Request);
        for (var i = 0; i < 200 && !rig.Clock.WindowArmed.Task.IsCompleted && !retrySubmit.IsCompleted; i++)
        {
            if (rig.Clock.HasPendingTimers)
            {
                rig.Clock.Advance(TimeSpan.FromMilliseconds(100));
            }

            await Task.Delay(10);
        }

        await rig.WaitForWindowAsync(retrySubmit);
        rig.Clock.Advance(Window);
        Ok(await retrySubmit);
        Assert.Equal(1, rig.Runtime.ApplyCount);
        Assert.True(rig.Runtime.ProxyApplied);
        Assert.Equal(3, rig.Runtime.Calls.Count(static c => c.StartsWith("verify-listeners:", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task HotReloadExceptionFallsBackToRestartAndGatewayOrRouteDriftTriggersSplitRouteReinstall()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(RevisionWithUserExclusions(1, ["10.0.0.0/8"]).Request);
        var before = await rig.StatusAsync();
        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        Assert.Equal(1, tunnel.InstallCount);
        Assert.Equal("192.0.2.1", tunnel.InstalledIpv4Gateway);

        // 1. Exception during post-reload verification must NOT report reload success; must fall back to supervised restart.
        rig.Runtime.ThrowOnGetTunnelDevice = true;
        var rev2 = RevisionWithUserExclusions(2, ["10.0.0.0/8"], keepAliveOffset: 10);
        // Once ReloadAsync catches the throw and triggers FinishStopAsync -> SendSigTerm, restore controller so fallback restart succeeds.
        rig.Runtime.EngineProcessExited += (_, _) => rig.Runtime.ThrowOnGetTunnelDevice = false;
        await rig.CommitAsync(rev2.Request);
        var afterFallback = await rig.StatusAsync();
        Assert.Equal(2, afterFallback.ActiveRevision);
        Assert.True(afterFallback.EngineGeneration > before.EngineGeneration);
        Assert.NotEqual(before.Pid, afterFallback.Pid);
        var installsAfterFallback = tunnel.InstallCount;

        // 2. Primary gateway drift during hot reload must reinstall split routes with the new gateway.
        rig.Runtime.Gateways = new PrimaryGateways("192.0.2.99", "2001:db8::99");
        await rig.CommitAsync(RevisionWithUserExclusions(3, ["10.0.0.0/8"], keepAliveOffset: 20).Request);
        Assert.Equal(installsAfterFallback + 1, tunnel.InstallCount);
        Assert.Equal("192.0.2.99", tunnel.InstalledIpv4Gateway);

        // 3. External kernel route removal (VerifyEngineSplitRoutes == false) during hot reload must reinstall routes.
        tunnel.SplitRoutesIntact = false;
        await rig.CommitAsync(RevisionWithUserExclusions(4, ["10.0.0.0/8"], keepAliveOffset: 30).Request);
        Assert.Equal(installsAfterFallback + 2, tunnel.InstallCount);

        // 4. Same-IP gateway swap across distinct physical interfaces (en0 idx 4 -> en1 idx 7) must reinstall split routes.
        rig.Runtime.Gateways = new PrimaryGateways(
            new PrimaryGateway("192.0.2.99", 7, "en1"),
            new PrimaryGateway("2001:db8::99", 7, "en1"));
        await rig.CommitAsync(RevisionWithUserExclusions(5, ["10.0.0.0/8"], keepAliveOffset: 40).Request);
        Assert.Equal(installsAfterFallback + 3, tunnel.InstallCount);
        Assert.Equal((ushort)7, tunnel.InstalledIpv4InterfaceIndex);
    }

    [Fact]
    public async Task SystemProxyIsRestoredOnEngineStopUnexpectedExitAbruptRootCrashAndFailedApply()
    {
        var sharedRoot = "/tmp/sb-h02-" + Guid.NewGuid().ToString("N")[..12];
        var backend = new FakeProxyBackend();
        var wifi = new ProxyService("office", "wifi");
        backend.Services[wifi] = new ProxySettings(new()
        {
            ["HTTPEnable"] = new(Number: 0),
            ["HTTPProxy"] = new(Text: "orig.example.invalid"),
            ["HTTPPort"] = new(Number: 3128),
            ["ExceptionsList"] = new(Strings: []),
        });
        try
        {
            await using (var rig = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false, proxyBackend: backend))
            {
                await rig.CommitAsync(SystemProxyRevision(1, expectedActiveRevision: 0, proxyPort: 7890).Request);
                Assert.True(rig.Runtime.ProxyApplied);
                Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);

                // 1. Explicit EngineStop must restore SystemProxy preferences and clear the journal.
                Ok(await rig.SendAsync(EngineStop));
                Assert.False(rig.Runtime.ProxyApplied);
                Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
                Assert.False(rig.Files.Exists(SystemProxyReconciler.JournalPath));

                // 2. Restart -> unexpected engine crash must restore SystemProxy immediately, then backoff restart re-applies it.
                Ok(await rig.SendAsync(EngineStart));
                Assert.True(rig.Runtime.ProxyApplied);
                Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);

                rig.Runtime.CrashEngine(exitCode: 1);
                Assert.False(rig.Runtime.ProxyApplied);
                Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
                Assert.False(rig.Files.Exists(SystemProxyReconciler.JournalPath));

                rig.Clock.Advance(TimeSpan.FromSeconds(3));
                for (var i = 0; i < 40 && !rig.Runtime.ProxyApplied; i++)
                {
                    await Task.Delay(15);
                }

                Assert.True(rig.Runtime.ProxyApplied);
                Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);

                // 3. Failed ApplySystemProxy (e.g. post-commit readback failure) must immediately compensate via RestoreSystemProxy.
                rig.Runtime.FailNextApplySystemProxy = true;
                var failedRev = SystemProxyRevision(2, expectedActiveRevision: 1, proxyPort: 7895);
                var failedSubmit = rig.SendAsync(ConfigSubmitRevision, failedRev.Request);
                await rig.WaitForWindowAsync(failedSubmit);
                rig.Clock.Advance(Window);
                Refused(await failedSubmit, ErrorCode.Unavailable);
                // Rollback to rev 1 restores rev 1's SystemProxy cleanly after compensating the failed rev 2 attempt.
                Assert.Equal(1, (await rig.StatusAsync()).ActiveRevision);
                Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);
            }

            // 4. Abrupt Root crash simulation: re-apply SystemProxy journal directly on disk and cold-start a fresh coordinator.
            var files = new RootFilesystem(sharedRoot);
            var crashReconciler = new SystemProxyReconciler(backend, files);
            crashReconciler.Apply(7890, 7890, ["localhost"], 99, TimeProvider.System);
            Assert.True(files.Exists(SystemProxyReconciler.JournalPath));
            Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);

            await using var recovered = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false, proxyBackend: backend);
            Assert.False(recovered.Files.Exists(SystemProxyReconciler.JournalPath));
            Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
        }
        finally
        {
            if (Directory.Exists(sharedRoot))
            {
                Directory.Delete(sharedRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task GuardTunnelToGuardTunnelRevisionUpdatesInPlaceWithoutTearingDownGuardAndRollsBackPartialDelta()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(GuardTunnelRevision(1, expectedActiveRevision: 0, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
            faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        var dns = Assert.IsType<DnsHandle>(rig.Runtime.Dns);
        Assert.True(tunnel.BlockIpv6);
        Assert.Equal("198.18.0.2", dns.CurrentTarget);

        // 1. Toggle blockIpv6=false + change DNS target + change fault policy strictly in place (zero utun teardown).
        await rig.CommitAsync(GuardTunnelRevision(2, expectedActiveRevision: 1, blockIpv6: false, fakeIpPool: "198.18.64.1/18",
            faultPolicy: GuardFaultPolicy.ReleaseAfterTimeout, faultTimeoutSeconds: 45).Request);
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.Same(dns, rig.Runtime.Dns);
        Assert.False(tunnel.Disposed);
        Assert.False(dns.Disposed);
        Assert.Equal(1, tunnel.GuardRouteUpdateCount);
        Assert.False(tunnel.BlockIpv6);
        Assert.Equal(1, dns.UpdateCount);
        Assert.Equal("198.18.64.2", dns.CurrentTarget);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);

        // 2. Toggle blockIpv6=true back in place.
        await rig.CommitAsync(GuardTunnelRevision(3, expectedActiveRevision: 2, blockIpv6: true, fakeIpPool: "198.18.64.1/18",
            faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.False(tunnel.Disposed);
        Assert.Equal(2, tunnel.GuardRouteUpdateCount);
        Assert.True(tunnel.BlockIpv6);

        // 3. Inject DNS update failure mid-reconfiguration (after SCDynamicStoreSetValue write, simulating failed readback):
        //    both route delta AND pre-readback DNS mutation must roll back and guard must stay GuardTunnelActive.
        rig.Runtime.FailNextDnsUpdateAfterWrite = true;
        Refused(await rig.SendAsync(ConfigSubmitRevision,
            GuardTunnelRevision(4, expectedActiveRevision: 3, blockIpv6: false, fakeIpPool: "198.18.0.1/16",
                faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request),
            ErrorCode.Unavailable);
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.Same(dns, rig.Runtime.Dns);
        Assert.False(tunnel.Disposed);
        Assert.False(dns.Disposed);
        Assert.True(tunnel.BlockIpv6);
        Assert.Equal("198.18.64.2", dns.CurrentTarget);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);
    }

    [Fact]
    public async Task ExplicitEngineStopFailsClosedWhenSystemProxyRestorationFailsOrLeavesUnresolvedServices()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(SystemProxyRevision(1, expectedActiveRevision: 0, proxyPort: 7890).Request);
        Assert.True(rig.Runtime.ProxyApplied);

        // 1. Restoration transport/system failure must fail EngineStop and keep tracking the applied proxy.
        rig.Runtime.FailRestoreSystemProxy = true;
        Refused(await rig.SendAsync(EngineStop), ErrorCode.Unavailable);
        Assert.True(rig.Runtime.ProxyApplied);
        rig.Runtime.FailRestoreSystemProxy = false;

        // 2. Unresolved macOS services during restoration must also fail EngineStop (never silently succeed).
        rig.Runtime.UnresolvedRestoreService = "wifi";
        Refused(await rig.SendAsync(EngineStop), ErrorCode.Unavailable);
        Assert.True(rig.Runtime.ProxyApplied);

        // 3. Once restoration resolves every service, EngineStop confirms success and clears tracking.
        rig.Runtime.UnresolvedRestoreService = null;
        Ok(await rig.SendAsync(EngineStop));
        Assert.False(rig.Runtime.ProxyApplied);
    }

    [Fact]
    public async Task PartialSystemProxyRestorationForcesJournalReconciliationAndReapplicationOnRestart()
    {
        var sharedRoot = "/tmp/sb-p-" + Guid.NewGuid().ToString("N")[..8];
        var backend = new FakeProxyBackend();
        var wifi = new ProxyService("office", "wifi");
        var ethernet = new ProxyService("office", "ethernet");
        backend.Services[wifi] = new ProxySettings(new()
        {
            ["HTTPEnable"] = new(Number: 0),
            ["HTTPProxy"] = new(Text: "orig-wifi.example.invalid"),
            ["HTTPPort"] = new(Number: 3128),
            ["ExceptionsList"] = new(Strings: []),
        });
        backend.Services[ethernet] = new ProxySettings(new()
        {
            ["HTTPEnable"] = new(Number: 0),
            ["HTTPProxy"] = new(Text: "orig-eth.example.invalid"),
            ["HTTPPort"] = new(Number: 3129),
            ["ExceptionsList"] = new(Strings: []),
        });
        try
        {
            await using var rig = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false, proxyBackend: backend);
            await rig.CommitAsync(SystemProxyRevision(1, expectedActiveRevision: 0, proxyPort: 7890).Request);
            Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);
            Assert.Equal(7890, backend.Services[ethernet]!.Values["HTTPPort"].Number);

            // Simulate ethernet failing writes during stop: SystemProxyReconciler restores wifi back to 3128 while
            // keeping ethernet unresolved in the journal.
            backend.IgnoreWritesFor.Add(ethernet);
            Refused(await rig.SendAsync(EngineStop), ErrorCode.Unavailable);
            Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
            Assert.Equal(7890, backend.Services[ethernet]!.Values["HTTPPort"].Number);
            Assert.True(rig.Files.Exists(SystemProxyReconciler.JournalPath));

            // Starting the same committed revision while ethernet remains unresolved MUST fail closed (never skip proxy reconciliation).
            Refused(await rig.SendAsync(EngineStart), ErrorCode.Unavailable);
            Assert.Equal(3128, backend.Services[wifi]!.Values["HTTPPort"].Number);
            Assert.Equal(EnginePhase.Stopped, (await rig.StatusAsync()).EnginePhase);

            // Once ethernet becomes writable again, starting the same committed revision retires the journal AND
            // re-applies port 7890 to BOTH wifi and ethernet.
            backend.IgnoreWritesFor.Clear();
            Ok(await rig.SendAsync(EngineStart));
            Assert.Equal(7890, backend.Services[wifi]!.Values["HTTPPort"].Number);
            Assert.Equal(7890, backend.Services[ethernet]!.Values["HTTPPort"].Number);
            Assert.Equal(EnginePhase.Running, (await rig.StatusAsync()).EnginePhase);
        }
        finally
        {
            if (Directory.Exists(sharedRoot))
            {
                Directory.Delete(sharedRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task FailedInPlaceGuardCompensationInvalidatesCachedHealthAndForcesRollbackVerification()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(GuardTunnelRevision(1, expectedActiveRevision: 0, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
            faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        var dns = Assert.IsType<DnsHandle>(rig.Runtime.Dns);

        // Case A: Rev 2 removes IPv6 routes, fails DNS update, AND fails route rollback compensation once.
        // Rollback to rev 1 must NOT short-circuit on cached _guardRoutes; it must explicitly re-apply rev 1's routes and DNS.
        rig.Runtime.FailNextDnsUpdateAfterWrite = true;
        rig.Runtime.FailNextGuardRouteUpdatesAfter = (Skip: 1, FailCount: 1);
        rig.Runtime.Calls.Clear();
        var rev2 = GuardTunnelRevision(2, expectedActiveRevision: 1, blockIpv6: false, fakeIpPool: "198.18.64.1/18",
            faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30);
        Refused(await rig.SendAsync(ConfigSubmitRevision, rev2.Request), ErrorCode.Unavailable);

        // Rev 1 rollback re-verified both routes (True) and DNS (198.18.0.2) before confirming RolledBack.
        Assert.Equal(1, (await rig.StatusAsync()).ActiveRevision);
        Assert.Equal("RolledBack", (await rig.StatusAsync()).LastOutcome?.LastOutcome);
        Assert.True(tunnel.BlockIpv6);
        Assert.Equal("198.18.0.2", dns.CurrentTarget);
        // 3 calls: rev2 forward (false), rev2 compensation (true -> threw), rev1 rollback forced verify (true -> succeeded).
        Assert.Equal(3, rig.Runtime.Calls.Count(c => c.StartsWith("update-guard-routes:", StringComparison.Ordinal)));

        // Case B: If guard route updates keep failing during both compensation AND rollback verification,
        // rollback MUST fail closed into RollbackFailed instead of claiming healthy protection.
        rig.Runtime.FailNextDnsUpdateAfterWrite = true;
        rig.Runtime.FailNextGuardRouteUpdatesAfter = (Skip: 1, FailCount: 10);
        var rev3 = GuardTunnelRevision(3, expectedActiveRevision: 1, blockIpv6: false, fakeIpPool: "198.18.64.1/18",
            faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30);
        Refused(await rig.SendAsync(ConfigSubmitRevision, rev3.Request), ErrorCode.Unavailable);

        var failedStatus = await rig.StatusAsync();
        Assert.Equal(ConfigRevisionPhase.RollbackFailed, failedStatus.RevisionPhase);
        Assert.Equal("RollbackFailed", failedStatus.LastOutcome?.LastOutcome);
        Assert.Equal(GuardPhase.HoldingOnFault, failedStatus.GuardPhase);
    }

    [Fact]
    public async Task InPlaceGuardReconfigurationDuringHoldingOnFaultReschedulesFaultReleaseTimer()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(GuardTunnelRevision(1, expectedActiveRevision: 0, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
            faultPolicy: GuardFaultPolicy.ReleaseAfterTimeout, faultTimeoutSeconds: 30).Request);
        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);

        // Exhaust automatic restart attempts (MaxRestartsInWindow = 5) so Engine enters Faulted and Guard enters HoldingOnFault (30s timer).
        for (var attempt = 0; attempt < EngineLifecycleFsm.MaxRestartsInWindow; attempt++)
        {
            for (var wait = 0; wait < 40 && rig.Runtime.Pid is null; wait++)
            {
                await Task.Delay(10);
            }

            Assert.NotNull(rig.Runtime.Pid);
            rig.Runtime.CrashEngine(exitCode: 1);
            if (attempt < EngineLifecycleFsm.MaxRestartsInWindow - 1)
            {
                for (var wait = 0; wait < 40 && (await rig.StatusAsync()).EnginePhase != EnginePhase.Backoff; wait++)
                {
                    await Task.Delay(10);
                }

                rig.Clock.Advance(TimeSpan.FromSeconds(16));
            }
        }

        for (var wait = 0; wait < 40 && (await rig.StatusAsync()).GuardPhase != GuardPhase.HoldingOnFault; wait++)
        {
            await Task.Delay(10);
        }

        Assert.Equal(GuardPhase.HoldingOnFault, (await rig.StatusAsync()).GuardPhase);
        Assert.Equal(EnginePhase.Faulted, (await rig.StatusAsync()).EnginePhase);

        // Advance 25s into the 30s fault timer (leaving 5s on the old deadline), then submit a repair revision
        // extending the fault timeout to 60s while holding engine tunnel discovery briefly across the old 30s mark.
        rig.Clock.Advance(TimeSpan.FromSeconds(25));
        rig.Runtime.Calls.Clear();
        rig.Runtime.TransientTunnelDeviceMisses = 50;
        var repair = rig.SendAsync(ConfigSubmitRevision,
            GuardTunnelRevision(2, expectedActiveRevision: 1, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
                faultPolicy: GuardFaultPolicy.ReleaseAfterTimeout, faultTimeoutSeconds: 60).Request);
        for (var i = 0; i < 40 && !rig.Runtime.Calls.Contains("tun-device"); i++)
        {
            await Task.Delay(10);
        }

        // Advancing 7s (32s total since fault: past the old 30s timer, within the 10s engine start timeout and new 60s timer) must NOT unseal!
        rig.Clock.Advance(TimeSpan.FromSeconds(7));
        await Task.Delay(20);
        Assert.False(tunnel.Disposed);
        Assert.Equal(GuardPhase.HoldingOnFault, (await rig.StatusAsync()).GuardPhase);

        // Let engine tunnel discovery finish so recovery completes in place without closing utun_guard.
        rig.Runtime.TransientTunnelDeviceMisses = 0;
        for (var i = 0; i < 200 && !rig.Clock.WindowArmed.Task.IsCompleted && !repair.IsCompleted; i++)
        {
            if (rig.Clock.HasPendingTimers)
            {
                rig.Clock.Advance(TimeSpan.FromMilliseconds(100));
            }

            await Task.Delay(10);
        }

        await rig.WaitForWindowAsync(repair);
        rig.Clock.Advance(Window);
        Ok(await repair);
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.False(tunnel.Disposed);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);
    }

    [Fact]
    public async Task RealMacRootRuntimeServicesVerifiesActiveRevisionSymlinkAndGeodataDependencies()
    {
        var tempRoot = "/private/tmp/sb-h04-real-" + Guid.NewGuid().ToString("N")[..12];
        try
        {
            var layout = new RootLayout(tempRoot);
            var files = new RootFilesystem(tempRoot);
            var revisions = new RevisionStore(layout, files);
            var promoter = new StagedAssetPromoter(layout, files);
            using var runtime = new MacRootRuntimeServices(layout, files, new FakeTimeProvider());

            string Stage(byte[] content)
            {
                var path = Path.Combine(tempRoot, "staged-" + Guid.NewGuid().ToString("N")[..8]);
                Directory.CreateDirectory(tempRoot);
                File.WriteAllBytes(path, content);
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                return path;
            }

            // 1. Install real minimal MMDB v2 + GeoSite .dat and verify immediate mirroring into engine/home/.
            var countryMmdb = ValidMmdbBytes();
            var geoSiteDat = ValidGeoSiteDatBytes();
            Assert.True(promoter.InstallGeodata(GeodataKind.CountryMmdb, Stage(countryMmdb), Digest(countryMmdb)).IsSuccess);
            Assert.True(promoter.InstallGeodata(GeodataKind.GeoSite, Stage(geoSiteDat), Digest(geoSiteDat)).IsSuccess);
            Assert.True(files.VerifyRegularFile(layout.EngineHomeDir + "/Country.mmdb"));
            Assert.True(files.VerifyRegularFile(layout.EngineHomeDir + "/geosite.dat"));

            // 2. Promote a classical rule provider using spaced geo rules under the compiler's exact materialized basename.
            var rulePayload = "payload:\n  - \"GEOIP , CN\"\n  - \"(AND,( GEOSITE , cn ),( DOMAIN , a.test ))\"\n"u8.ToArray();
            var materializedRuleFile = Path.GetFileName(
                MihomoConfigCompiler.BuildMaterializedProviderPath(layout.EngineProvidersDir, "rule", "geo", "yaml"));
            Assert.True(promoter.InstallProvider("rule", materializedRuleFile, Stage(rulePayload), Digest(rulePayload)).IsSuccess);

            // 3. Commit rev 1 referencing geo.yaml with active.yaml -> rev-1/config.yaml symlink and verify via real MacRootRuntimeServices.
            var clock = new FakeTimeProvider();
            var ruleProvider = RuleProviderSpec.Create(
                EntityId.NewGuidV7(clock),
                ProviderName.Create("geo").Value,
                ProviderSourceKind.LocalFile,
                RuleSetBehavior.Classical,
                RuleSetFormat.Structured,
                localFilePath: SafeRelativeFilePath.Create("geo.yaml").Value,
                refreshIntervalSeconds: 3600).Value;
            var cfg = NetworkConfiguration.Create(
                TrafficSettings.CreateDefault(),
                BasicEngineSettings.CreateDefault(),
                EngineProfileSettings.CreateDefault(),
                TunnelSettings.CreateDefault(),
                DnsSettings.CreateDefault(),
                SnifferSettings.CreateDefault(),
                exits: [],
                proxyProviders: [],
                ruleProviders: [ruleProvider],
                proxyGroups: [],
                rules: [LeafRoutingRule.Create(RuleKind.RuleSet, "geo", ProxyName.Direct).Value, LeafRoutingRule.CreateMatch(ProxyName.Direct).Value],
                clock).Value;
            var snapshot = CanonicalConfigJsonCodec.Serialize(cfg);
            var compiled = new MihomoConfigCompiler().Compile(cfg, new Dictionary<SecretReference, string>(),
                materializedProviderRootPath: layout.EngineProvidersDir).Value;
            var candidate = revisions.CompileCandidate(snapshot, null, compiled.PayloadSha256Hex, previous: null).Value;
            Assert.True(revisions.WriteStaged(1, candidate).IsSuccess);
            revisions.SwapActive(1);
            revisions.SaveOutcome(new RevisionOutcomeRecord(1, 0, 1, "Committed", clock.GetUtcNow()));

            var verified = await runtime.VerifyActiveConfigAssetsAsync();
            Assert.True(verified.IsSuccess, verified.IsFailure ? verified.Error.Message : null);

            // 4. Corrupting installed country.mmdb must fail VerifyActiveConfigAssetsAsync closed.
            files.PlaceFileAtomically(layout.EngineGeodataDir + "/country.mmdb", "corrupt"u8);
            Assert.True((await runtime.VerifyActiveConfigAssetsAsync()).IsFailure);

            // 5. Under active geodata-mode: true, installing a GEOIP rule provider requires geoip.dat (not country.mmdb).
            var geoModeBasic = BasicEngineSettings.Create(ProxyPort.Default, null, null, false, BindHost.Loopback, null,
                RoutingMode.Rule, false, EngineLogLevel.Info, true, true, 30, geodataMode: true).Value;
            var geoModeCfg = NetworkConfiguration.Create(
                TrafficSettings.CreateDefault(), geoModeBasic, EngineProfileSettings.CreateDefault(),
                TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(), SnifferSettings.CreateDefault(),
                [], [], [], [], [LeafRoutingRule.CreateMatch(ProxyName.Direct).Value], clock).Value;
            var geoModeSnap = CanonicalConfigJsonCodec.Serialize(geoModeCfg);
            var geoModeCompiled = new MihomoConfigCompiler().Compile(geoModeCfg, new Dictionary<SecretReference, string>()).Value;
            var geoModeCand = revisions.CompileCandidate(geoModeSnap, null, geoModeCompiled.PayloadSha256Hex, previous: null).Value;
            Assert.True(revisions.WriteStaged(2, geoModeCand).IsSuccess);
            revisions.SwapActive(2);
            revisions.SaveOutcome(new RevisionOutcomeRecord(2, 1, 2, "Committed", clock.GetUtcNow()));
            files.PlaceFileAtomically(layout.EngineGeodataDir + "/country.mmdb", countryMmdb);

            var geoIpRule = "payload:\n  - \"GEOIP , CN\"\n"u8.ToArray();
            Assert.IsType<BusinessRuleError>(promoter.InstallProvider("rule", "geo-dat.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);

            // 5b. Displacing active.yaml to an older valid retained revision (rev-1 with geodata-mode: false)
            //     while rev 2 is the authoritative active revision MUST fail closed (never downgrade geodata-mode).
            revisions.SwapActive(1);
            Assert.IsType<SecurityViolationError>(
                promoter.InstallProvider("rule", "geo-displaced.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);
            Assert.IsType<SecurityViolationError>(
                (await promoter.InstallProviderAsync("rule", "geo-displaced2.yaml", Stage(geoIpRule), Digest(geoIpRule),
                    authoritativeActiveRevision: 2)).Error);
            Assert.IsType<SecurityViolationError>((await runtime.VerifyActiveConfigAssetsAsync()).Error);

            // 5c. Deleting revision-state.json while active.yaml exists MUST also fail closed.
            files.DeleteFileNoFollow(layout.RevisionStatePath);
            Assert.IsType<SecurityViolationError>(
                promoter.InstallProvider("rule", "geo-no-outcome.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);
            Assert.IsType<SecurityViolationError>((await runtime.VerifyActiveConfigAssetsAsync()).Error);

            // 5d. Pending transitions must pin the exact intended revision and refuse unapproved Pending records.
            revisions.SaveOutcome(new RevisionOutcomeRecord(1, 0, 2, "Pending", clock.GetUtcNow(), InFlightRevision: 2, IsRollback: false));
            revisions.SwapActive(1);
            // Applying candidate rev 2 while active.yaml is displaced back to rev 1 MUST fail closed.
            Assert.IsType<SecurityViolationError>(
                (await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 2, allowPendingTransition: true)).Error);
            // Steady-state calls (allowPendingTransition: false) MUST refuse Pending records even when revision matches.
            Assert.IsType<SecurityViolationError>(
                (await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 1, allowPendingTransition: false)).Error);
            Assert.IsType<SecurityViolationError>((await runtime.VerifyActiveConfigAssetsAsync()).Error);
            Assert.IsType<SecurityViolationError>(
                promoter.InstallProvider("rule", "geo-pending.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);
            revisions.SwapActive(2);
            Assert.IsType<SecurityViolationError>(
                (await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 2, allowPendingTransition: false)).Error);
            // Automatic rollback expecting rev 1 while active.yaml points to rev 2 MUST fail closed.
            Assert.IsType<SecurityViolationError>(
                (await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 1, allowPendingTransition: true)).Error);
            // Authorized Pending transition for the exact intended candidate rev 2 passes revision identity
            // (and reaches geodata verification, requiring geoip.dat for geodata-mode: true).
            Assert.IsType<BusinessRuleError>(
                (await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 2, allowPendingTransition: true)).Error);
            var geoIpDat = ValidGeoIpDatBytes();
            Assert.True(promoter.InstallGeodata(GeodataKind.GeoIp, Stage(geoIpDat), Digest(geoIpDat)).IsSuccess);
            Assert.True((await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 2, allowPendingTransition: true)).IsSuccess);

            // Restore authoritative rev 2 state and prove valid geoip.dat installation unblocks promotion.
            revisions.SaveOutcome(new RevisionOutcomeRecord(2, 1, 2, "Committed", clock.GetUtcNow()));
            revisions.SwapActive(2);
            Assert.True(promoter.InstallProvider("rule", "geo-dat.yaml", Stage(geoIpRule), Digest(geoIpRule)).IsSuccess);

            // 6. Tampered or unreadable active revision must fail closed (never fall back to accepting either GeoIP format).
            files.PlaceFileAtomically(layout.RevisionConfigPath(2), "tampered: true\n"u8);
            Assert.IsType<SecurityViolationError>(
                promoter.InstallProvider("rule", "geo-tampered.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);

            // 7. Missing active.yaml when revision-state.json records a committed revision must also fail closed.
            files.DeleteFileNoFollow(layout.ActiveConfigPath);
            revisions.SaveOutcome(new RevisionOutcomeRecord(2, 1, 2, "Committed", clock.GetUtcNow()));
            Assert.IsType<SecurityViolationError>(
                promoter.InstallProvider("rule", "geo-missing-active.yaml", Stage(geoIpRule), Digest(geoIpRule)).Error);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ConcurrentEmergencyUnsealDuringInPlaceGuardReconfigurationDoesNotDeadlock()
    {
        // Case 1: Unseal preempts in-place reconfiguration right as DNS update finishes and rev 2 enters the
        // post-DNS commit check (!committed), while TunnelHandle.Dispose joins a drain thread calling onDropped -> _guardLock.
        await using (var rig = new Supervisor())
        {
            await rig.CommitAsync(GuardTunnelRevision(1, expectedActiveRevision: 0, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
                faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
            var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
            using var enteredDnsUpdate = new ManualResetEventSlim(false);
            using var enteredTunnelDispose = new ManualResetEventSlim(false);

            rig.Runtime.OnBeforeDnsUpdate = () =>
            {
                enteredDnsUpdate.Set();
                Assert.True(enteredTunnelDispose.Wait(TimeSpan.FromSeconds(3)));
            };
            rig.Runtime.OnTunnelDispose = onDropped =>
            {
                enteredTunnelDispose.Set();
                var drain = new Thread(() =>
                {
                    Thread.Sleep(20);
                    onDropped(1);
                });
                drain.Start();
                drain.Join();
            };

            var submit = rig.SendAsync(ConfigSubmitRevision,
                GuardTunnelRevision(2, expectedActiveRevision: 1, blockIpv6: false, fakeIpPool: "198.18.64.1/18",
                    faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
            Assert.True(enteredDnsUpdate.Wait(TimeSpan.FromSeconds(3)));

            var unseal = rig.SendAsync(GuardUnseal, socket: RootLocal);
            await Task.WhenAll(submit, unseal).WaitAsync(TimeSpan.FromSeconds(3));

            Ok(await unseal);
            Refused(await submit, ErrorCode.Conflict);
            Assert.True(tunnel.Disposed);
            Assert.Equal(1, tunnel.GuardRouteUpdateCount);
            Assert.Equal(GuardPhase.Open, (await rig.StatusAsync()).GuardPhase);
        }

        // Case 2: DNS update throws while Unseal concurrently tears down the tunnel and joins the drain thread.
        await using (var rig = new Supervisor())
        {
            await rig.CommitAsync(GuardTunnelRevision(1, expectedActiveRevision: 0, blockIpv6: true, fakeIpPool: "198.18.0.1/16",
                faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
            var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
            using var enteredDnsUpdate = new ManualResetEventSlim(false);
            using var enteredTunnelDispose = new ManualResetEventSlim(false);

            rig.Runtime.OnBeforeDnsUpdate = () =>
            {
                enteredDnsUpdate.Set();
                Assert.True(enteredTunnelDispose.Wait(TimeSpan.FromSeconds(3)));
                throw new IOException("Synthetic concurrent DNS update failure.");
            };
            rig.Runtime.OnTunnelDispose = onDropped =>
            {
                enteredTunnelDispose.Set();
                var drain = new Thread(() =>
                {
                    Thread.Sleep(20);
                    onDropped(1);
                });
                drain.Start();
                drain.Join();
            };

            var submit = rig.SendAsync(ConfigSubmitRevision,
                GuardTunnelRevision(2, expectedActiveRevision: 1, blockIpv6: false, fakeIpPool: "198.18.64.1/18",
                    faultPolicy: GuardFaultPolicy.HoldUntilUnseal, faultTimeoutSeconds: 30).Request);
            Assert.True(enteredDnsUpdate.Wait(TimeSpan.FromSeconds(3)));

            var unseal = rig.SendAsync(GuardUnseal, socket: RootLocal);
            await Task.WhenAll(submit, unseal).WaitAsync(TimeSpan.FromSeconds(3));

            Ok(await unseal);
            Assert.False((await submit).Ok);
            Assert.True(tunnel.Disposed);
            Assert.Equal(1, tunnel.GuardRouteUpdateCount);
            Assert.Equal(GuardPhase.Open, (await rig.StatusAsync()).GuardPhase);
        }
    }

    [Fact]
    public void MacGuardTunnelDeviceReconcileCoreRemovesSurvivingPartialIpv6RouteAndFailsIfObsoleteRemains()
    {
        const uint utunIndex = 42;
        var v4a = RoutePrefix.Create("0.0.0.0/1").Value;
        var v4b = RoutePrefix.Create("128.0.0.0/1").Value;
        var v6a = RoutePrefix.Create("2000::/3").Value;
        var v6b = RoutePrefix.Create("fc00::/7").Value;

        var kernel = new HashSet<RouteEntry> { new(v4a, utunIndex), new(v4b, utunIndex) };
        var tracked = new List<RoutePrefix> { v4a, v4b };
        var known = new HashSet<RoutePrefix> { v4a, v4b };
        var failAdd = new HashSet<RoutePrefix> { v6b };
        var failDelete = new HashSet<RoutePrefix> { v6a };
        var silentNoOpDelete = new HashSet<RoutePrefix>();

        HashSet<RouteEntry> ReadSnapshot() => [.. kernel];
        static bool Contains(HashSet<RouteEntry> snap, RouteEntry entry) => snap.Contains(entry);
        void Change(RouteEntry entry, RouteOperation op)
        {
            if (op == RouteOperation.Add)
            {
                if (failAdd.Contains(entry.Prefix))
                {
                    throw new IOException("Synthetic PF_ROUTE add failure.");
                }

                kernel.Add(entry);
            }
            else
            {
                if (failDelete.Contains(entry.Prefix))
                {
                    throw new IOException("Synthetic PF_ROUTE delete failure.");
                }

                if (!silentNoOpDelete.Contains(entry.Prefix))
                {
                    kernel.Remove(entry);
                }
            }
        }

        // 1. Adding IPv6 fails on fc00::/7 AND compensation fails to delete 2000::/3 -> 2000::/3 survives in kernel.
        Assert.Throws<IOException>(() => MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: true, [v4a, v4b, v6a, v6b], () => { }));
        Assert.Contains(new RouteEntry(v6a, utunIndex), kernel);
        Assert.Contains(v6a, tracked);

        // 2. Even if tracked bookkeeping were stale (IPv4-only), rolling back while 2000::/3 cannot be deleted MUST fail closed.
        tracked.Clear();
        tracked.AddRange([v4a, v4b]);
        Assert.Throws<IOException>(() => MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: false, [v4a, v4b], () => { }));
        Assert.Contains(new RouteEntry(v6a, utunIndex), kernel);

        // 3. Silent no-op delete that leaves obsolete 2000::/3 in the kernel MUST fail VerifyPresenceAndAbsence.
        failDelete.Clear();
        silentNoOpDelete.Add(v6a);
        Assert.Throws<IOException>(() => MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: false, [v4a, v4b], () => { }));
        Assert.Contains(new RouteEntry(v6a, utunIndex), kernel);

        // 4. Once delete succeeds, IPv4-only reconciliation discovers and removes surviving 2000::/3 and verifies absence.
        silentNoOpDelete.Clear();
        MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: false, [v4a, v4b], () => { });
        Assert.Equal([new RouteEntry(v4a, utunIndex), new RouteEntry(v4b, utunIndex)], kernel.OrderBy(r => r.Prefix.Cidr));
        Assert.Equal([v4a, v4b], tracked);

        // 5. Partial silent delete during IPv6 disable (2000::/3 deleted, fc00::/7 silently retained):
        //    VerifyPresenceAndAbsence throws AND rebuilds tracked bookkeeping from the live kernel snapshot.
        failAdd.Clear();
        MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: true, [v4a, v4b, v6a, v6b], () => { });
        Assert.Equal(4, kernel.Count);
        Assert.Equal(4, tracked.Count);

        silentNoOpDelete.Add(v6b);
        Assert.Throws<IOException>(() => MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: false, [v4a, v4b], () => { }));
        Assert.DoesNotContain(v6a, tracked);
        Assert.Contains(v6b, tracked);
        Assert.Equal([v4a, v4b, v6b], tracked.OrderBy(p => p.Cidr));

        silentNoOpDelete.Clear();
        MacGuardTunnelDevice.ReconcileGuardRoutesCore(
            ReadSnapshot, Contains, Change, tracked, known, utunIndex, blockIpv6: false, [v4a, v4b], () => { });
        Assert.Equal([new RouteEntry(v4a, utunIndex), new RouteEntry(v4b, utunIndex)], kernel.OrderBy(r => r.Prefix.Cidr));
        Assert.Equal([v4a, v4b], tracked);
    }

    [Fact]
    public async Task InterruptedOperatorRollbackPreservesCommittedTargetRevisionAndRecordsInterrupted()
    {
        var sharedRoot = "/private/tmp/sb-m05-rb-" + Guid.NewGuid().ToString("N")[..12];
        try
        {
            await using (var rig = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false))
            {
                await rig.CommitAsync(Revision(1).Request);
                await rig.CommitAsync(Revision(2).Request);
                Assert.True(File.Exists(rig.Layout.RevisionConfigPath(1)));
                Assert.True(File.Exists(rig.Layout.RevisionConfigPath(2)));
            }

            // Simulate a Root crash while rolling back from rev 2 to rev 1 (Pending + IsRollback=true).
            var layout = new RootLayout(sharedRoot);
            var files = new RootFilesystem(sharedRoot);
            var store = new RevisionStore(layout, files);
            store.SaveOutcome(new RevisionOutcomeRecord(
                ActiveRevision: 2,
                PreviousGoodRevision: 1,
                LastOperationId: 9,
                LastOutcome: "Pending",
                UpdatedAtUtc: new DateTimeOffset(2026, 10, 1, 12, 0, 0, TimeSpan.Zero),
                SchemaVersion: 1,
                InFlightRevision: 1,
                IsRollback: true));

            await using var recovered = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false);
            var status = await recovered.StatusAsync();
            Assert.Equal(2, status.ActiveRevision);
            Assert.Equal("Interrupted", status.LastOutcome?.LastOutcome);
            Assert.Equal(1, status.LastOutcome?.InFlightRevision);
            Assert.True(status.LastOutcome?.IsRollback);
            // Target historical revision 1 MUST NOT have been deleted during interrupted-rollback recovery.
            Assert.True(File.Exists(layout.RevisionConfigPath(1)));

            // Operator can immediately retry ConfigRollback to rev 1 cleanly.
            Ok(await recovered.SendAsync(ConfigRollback, new ConfigRollbackRequest(1)));
            Assert.Equal(1, (await recovered.StatusAsync()).ActiveRevision);
        }
        finally
        {
            if (Directory.Exists(sharedRoot))
            {
                Directory.Delete(sharedRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task RuleProviderWithClassicalGeoRulesRequiresVerifiedGeodataAtPromotionAndHotReload()
    {
        await using var rig = new Supervisor();
        var geoYaml = "payload:\n  - \"GEOSITE,cn\"\n  - \"GEOIP,US\"\n  - \"IP-ASN,13335\"\n"u8.ToArray();
        var geoTxt = "GEOSITE,cn\n"u8.ToArray();

        // Missing geodata must fail promotion for both .yaml and .txt rule providers.
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "geo.yaml", rig.Stage(geoYaml), Digest(geoYaml))),
            ErrorCode.BusinessRule);
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "geo.txt", rig.Stage(geoTxt), Digest(geoTxt))),
            ErrorCode.BusinessRule);

        // Install structurally valid geodata assets; promotion must now succeed.
        var validSite = ValidGeoSiteDatBytes();
        var validMmdb = ValidMmdbBytes();
        Ok(await rig.SendAsync(GeodataInstallStaged, new GeodataInstallStagedRequest(GeodataKind.GeoSite, rig.Stage(validSite), Digest(validSite))));
        Ok(await rig.SendAsync(GeodataInstallStaged, new GeodataInstallStagedRequest(GeodataKind.CountryMmdb, rig.Stage(validMmdb), Digest(validMmdb))));
        Ok(await rig.SendAsync(GeodataInstallStaged, new GeodataInstallStagedRequest(GeodataKind.AsnMmdb, rig.Stage(validMmdb), Digest(validMmdb))));

        Ok(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "geo.yaml", rig.Stage(geoYaml), Digest(geoYaml))));
        Ok(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "geo.txt", rig.Stage(geoTxt), Digest(geoTxt))));

        // Hot reload must abort BEFORE PUT /configs when active asset verification detects missing/corrupt assets.
        await rig.CommitAsync(Revision(1).Request);
        rig.Runtime.Calls.Clear();
        rig.Runtime.ActiveAssetVerifyResult = new SecurityViolationError("Active geodata failed verification.");
        Refused(await rig.SendAsync(EngineReload), ErrorCode.SecurityViolation);
        Assert.Contains("verify-assets", rig.Runtime.Calls);
        Assert.DoesNotContain("reload", rig.Runtime.Calls);
    }

    [Fact]
    public async Task DesiredEngineRunStatePersistsAcrossLifecycleTransitionsUnsealAndShutdown()
    {
        var sharedRoot = "/tmp/sb-run-" + Guid.NewGuid().ToString("N")[..12];
        try
        {
            await using (var rig = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false))
            {
                var runState = new EngineRunStateStore(rig.Layout, rig.Files);
                Assert.Null(runState.Read());

                // Commit sets DesiredRunning = true.
                await rig.CommitAsync(Revision(1).Request);
                Assert.True(runState.Read()?.DesiredRunning);

                // Commit rev 2 keeps DesiredRunning = true.
                await rig.CommitAsync(Revision(2).Request);
                Assert.True(runState.Read()?.DesiredRunning);

                // Explicit EngineStop sets DesiredRunning = false (and remains false if called when already stopped).
                Ok(await rig.SendAsync(EngineStop));
                Assert.False(runState.Read()?.DesiredRunning);
                Ok(await rig.SendAsync(EngineStop));
                Assert.False(runState.Read()?.DesiredRunning);

                // EngineStart and EngineRestart set DesiredRunning = true.
                Ok(await rig.SendAsync(EngineStart));
                Assert.True(runState.Read()?.DesiredRunning);
                Ok(await rig.SendAsync(EngineRestart));
                Assert.True(runState.Read()?.DesiredRunning);

                // Explicit IPC GuardUnseal sets DesiredRunning = false.
                Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
                Assert.False(runState.Read()?.DesiredRunning);

                // Stale submit fenced by a concurrent GuardUnseal cannot overwrite DesiredRunning = false.
                rig.Runtime.BlockValidation = true;
                var submit = rig.SendAsync(ConfigSubmitRevision, Revision(3).Request with { ExpectedActiveRevision = 2 });
                try
                {
                    await rig.Runtime.Validating.Task.WaitAsync(Deadline);
                    Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
                    Assert.False(runState.Read()?.DesiredRunning);
                }
                finally
                {
                    rig.Runtime.ReleaseValidation.TrySetResult();
                }

                Refused(await submit, ErrorCode.Conflict);
                Assert.False(runState.Read()?.DesiredRunning);

                // ConfigRollback to rev 1 sets DesiredRunning = true and survives DisposeAsync.
                Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(1), RootLocal));
                Assert.True(runState.Read()?.DesiredRunning);
            }

            // DisposeAsync must preserve DesiredRunning = true on disk, and cold restart auto-starts cleanly.
            await using (var recovered = new Supervisor(rootPrefix: sharedRoot, deleteOnDispose: false))
            {
                var runState = new EngineRunStateStore(recovered.Layout, recovered.Files);
                Assert.True(runState.Read()?.DesiredRunning);
                await recovered.Coordinator.StartRecoveredEngineIfDesiredAsync(CancellationToken.None);
                var status = await recovered.StatusAsync();
                Assert.Equal(EnginePhase.Running, status.EnginePhase);
                Assert.Equal(1, status.ActiveRevision);
            }
        }
        finally
        {
            if (Directory.Exists(sharedRoot))
            {
                Directory.Delete(sharedRoot, recursive: true);
            }
        }
    }

    private static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static byte[] ValidGeoIpDatBytes() =>
    [
        0x0A, 0x10,
        0x0A, 0x02, (byte)'C', (byte)'N',
        0x12, 0x08, 0x0A, 0x04, 198, 51, 100, 0, 0x10, 24,
        0x18, 0x00,
    ];

    private static byte[] ValidGeoSiteDatBytes() =>
    [
        0x0A, 0x14,
        0x0A, 0x02, (byte)'C', (byte)'N',
        0x12, 0x0E, 0x08, 0x02, 0x12, 0x0A, .. "example.cn"u8,
    ];

    private static byte[] ValidMmdbBytes()
    {
        using var ms = new MemoryStream();
        ms.Write([0x00, 0x00, 0x01, 0x00, 0x00, 0x01]);
        ms.Write(new byte[16]);
        ms.Write([0xAB, 0xCD, 0xEF, .. "MaxMind.com"u8]);
        void WriteStr(string s)
        {
            var utf8 = Encoding.UTF8.GetBytes(s);
            ms.WriteByte((byte)(0x40 | utf8.Length));
            ms.Write(utf8);
        }

        ms.WriteByte(0xE6);
        WriteStr("node_count");
        ms.Write([0xC1, 0x01]);
        WriteStr("record_size");
        ms.Write([0xA1, 0x18]);
        WriteStr("ip_version");
        ms.Write([0xA1, 0x06]);
        WriteStr("binary_format_major_version");
        ms.Write([0xA1, 0x02]);
        WriteStr("binary_format_minor_version");
        ms.Write([0xA0]);
        WriteStr("database_type");
        WriteStr("GeoLite2-Country");
        return ms.ToArray();
    }

    private sealed record TestRevision(ConfigSubmitRevisionRequest Request, string ExpectedYaml);

    private static TestRevision Revision(int number, bool restart = false)
    {
        var clock = new FakeTimeProvider();
        var port = restart ? 7890 + number : 7890;
        var basic = BasicEngineSettings.Create(
            ProxyPort.Create(port).Value,
            httpPort: null,
            socksPort: null,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30 + (number % 500),
            geodataMode: false).Value;
        var config = NetworkConfiguration.Create(
            TrafficSettings.CreateDefault(),
            basic,
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        return new(new ConfigSubmitRevisionRequest(number, number - 1, compiled.PayloadSha256Hex, snapshot), compiled.Payload);
    }

    private static TestRevision RevisionWithExitSecret(int number)
    {
        var clock = new FakeTimeProvider();
        var secretRef = SecretReference.New(clock);
        var secretValue = ExitSecretEnvelopeCodec.Encode(
            ExitSecretMaterial.Create(ExitProtocol.Trojan, "synthetic-root-exit-secret").Value);
        var exit = ExitSpec.Create(
            EntityId.NewGuidV7(clock),
            ProxyName.Create("Edge").Value,
            ExitProtocol.Trojan,
            HostEndpoint.Create("203.0.113.10").Value,
            ListenPort.Create(443).Value,
            udp: true,
            excludeFromAutoProbe: false,
            TrojanExitOptions.Create(sni: "edge.example.com").Value,
            secretRef).Value;
        var config = NetworkConfiguration.Create(
            TrafficSettings.CreateDefault(),
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [exit],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var secrets = new Dictionary<SecretReference, string> { [secretRef] = secretValue };
        var compiled = new MihomoConfigCompiler().Compile(config, secrets).Value;
        return new(
            new ConfigSubmitRevisionRequest(number, number - 1, compiled.PayloadSha256Hex, snapshot,
                new Dictionary<Guid, string> { [secretRef.Value] = secretValue }),
            compiled.Payload);
    }

    private static TestRevision RevisionWithUserExclusions(int number, string[] excludes, int keepAliveOffset = 0)
    {
        var clock = new FakeTimeProvider();
        var excludeCidrs = excludes.Select(static c => NetworkCidr.Create(c).Value).ToArray();
        var basic = BasicEngineSettings.Create(
            ProxyPort.Default,
            httpPort: null,
            socksPort: null,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30 + keepAliveOffset,
            geodataMode: false).Value;
        var tunnel = TunnelSettings.Create(
            enable: true,
            TunnelStack.System,
            autoRoute: true,
            autoRedirect: false,
            autoDetectInterface: true,
            strictRoute: false,
            mtu: 9000,
            dnsHijack: GuardRoutePolicy.DefaultDnsHijackEndpoints,
            routeAddresses: [],
            routeExcludeAddresses: excludeCidrs,
            endpointIndependentNat: true).Value;
        var config = NetworkConfiguration.Create(
            TrafficSettings.CreateDefault(),
            basic,
            EngineProfileSettings.CreateDefault(),
            tunnel,
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        return new(new ConfigSubmitRevisionRequest(number, number - 1, compiled.PayloadSha256Hex, snapshot), compiled.Payload);
    }

    private static TestRevision SystemProxyRevision(int number, long expectedActiveRevision, int proxyPort = 7890, int keepAliveOffset = 0)
    {
        var clock = new FakeTimeProvider();
        var traffic = TrafficSettings.Create(
            TrafficMode.SystemProxy,
            GuardMode.Off,
            GuardFaultPolicy.HoldUntilUnseal,
            TimeSpan.FromSeconds(30),
            blockIpv6WhenEngineIpv6Disabled: false).Value;
        var basic = BasicEngineSettings.Create(
            ProxyPort.Create(proxyPort).Value,
            httpPort: null,
            socksPort: null,
            allowLan: false,
            BindHost.Loopback,
            interfaceName: null,
            RoutingMode.Rule,
            ipv6: false,
            EngineLogLevel.Info,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30 + keepAliveOffset,
            geodataMode: false).Value;
        var tunnel = TunnelSettings.Create(
            enable: false,
            TunnelStack.System,
            autoRoute: false,
            autoRedirect: false,
            autoDetectInterface: true,
            strictRoute: false,
            mtu: 9000,
            dnsHijack: GuardRoutePolicy.DefaultDnsHijackEndpoints,
            routeAddresses: [],
            routeExcludeAddresses: [],
            endpointIndependentNat: true).Value;
        var config = NetworkConfiguration.Create(
            traffic,
            basic,
            EngineProfileSettings.CreateDefault(),
            tunnel,
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        return new(new ConfigSubmitRevisionRequest(number, expectedActiveRevision, compiled.PayloadSha256Hex, snapshot), compiled.Payload);
    }

    private static TestRevision GuardTunnelRevision(int number, long expectedActiveRevision, bool blockIpv6,
        string fakeIpPool, GuardFaultPolicy faultPolicy, int faultTimeoutSeconds)
    {
        var clock = new FakeTimeProvider();
        var traffic = TrafficSettings.Create(
            TrafficMode.Tun,
            GuardMode.GuardTunnel,
            faultPolicy,
            TimeSpan.FromSeconds(faultTimeoutSeconds),
            blockIpv6WhenEngineIpv6Disabled: blockIpv6).Value;
        var dns = DnsSettings.Create(
            enable: true,
            LoopbackListenEndpoint.Default,
            ipv6: false,
            DnsResolutionMode.SyntheticIp,
            SyntheticIpPool.Create(fakeIpPool).Value,
            GuardRoutePolicy.DefaultSyntheticIpBypassPatterns,
            GuardRoutePolicy.DefaultBootstrapNameservers,
            GuardRoutePolicy.DefaultBootstrapNameservers,
            GuardRoutePolicy.DefaultNameservers,
            fallback: [],
            DnsFallbackFilterSettings.CreateDefault()).Value;
        var config = NetworkConfiguration.Create(
            traffic,
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            dns,
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
        var snapshot = CanonicalConfigJsonCodec.Serialize(config);
        var compiled = new MihomoConfigCompiler().Compile(config, new Dictionary<SecretReference, string>()).Value;
        return new(new ConfigSubmitRevisionRequest(number, expectedActiveRevision, compiled.PayloadSha256Hex, snapshot), compiled.Payload);
    }

    [Fact]
    public async Task RevisionStoreReadsVerifiedLegacyGlobalSnapshotWhileCompileCandidateRejectsIt()
    {
        await using var supervisor = new Supervisor();
        var ruleCandidate = GuardTunnelRevision(1, 0, blockIpv6: false, "198.18.0.0/16", GuardFaultPolicy.HoldUntilUnseal, 30);
        var legacySnapshot = ruleCandidate.Request.CanonicalSnapshotJson
            .Replace("\"mode\":1,", "\"mode\":2,", StringComparison.Ordinal);
        var legacyYaml = ruleCandidate.ExpectedYaml
            .Replace("mode: rule", "mode: global", StringComparison.Ordinal);
        Assert.DoesNotContain("globalTarget", legacySnapshot, StringComparison.Ordinal);

        var store = new RevisionStore(supervisor.Layout, supervisor.Files);
        var refused = store.CompileCandidate(
            legacySnapshot,
            resolvedSecrets: null,
            PrivateFiles.Digest(Encoding.UTF8.GetBytes(legacyYaml)),
            previous: null);
        Assert.True(refused.IsFailure);
        Assert.IsType<ValidationFailedError>(refused.Error);

        var revDir = supervisor.Layout.RevisionDir(1);
        supervisor.Files.EnsureDirectory(revDir);
        var yamlBytes = Encoding.UTF8.GetBytes(legacyYaml);
        var snapshotBytes = Encoding.UTF8.GetBytes(legacySnapshot);
        supervisor.Files.PlaceFileAtomically(supervisor.Layout.RevisionConfigPath(1), yamlBytes);
        supervisor.Files.PlaceFileAtomically(revDir + "/sha256", Encoding.ASCII.GetBytes(PrivateFiles.Digest(yamlBytes)));
        supervisor.Files.PlaceFileAtomically(supervisor.Layout.RevisionSnapshotPath(1), snapshotBytes);
        supervisor.Files.PlaceFileAtomically(supervisor.Layout.RevisionSnapshotPinPath(1), Encoding.ASCII.GetBytes(PrivateFiles.Digest(snapshotBytes)));

        var verified = store.ReadVerifiedRevision(1);
        Assert.Equal(RoutingMode.Global, verified.Configuration.Basic.Mode);
        Assert.Null(verified.Configuration.Basic.GlobalTarget);
    }

    private static void Ok(IpcResponseFrame response)
    {
        Assert.True(response.Ok, response.Error?.Code.ToString());
        Assert.Null(response.Error);
    }

    private static void Refused(IpcResponseFrame response, ErrorCode code)
    {
        Assert.False(response.Ok);
        Assert.Equal(code, response.Error?.Code);
        Assert.Null(response.PayloadJson);
    }

    private static T Read<T>(IpcResponseFrame response, JsonTypeInfo<T> type) where T : class
    {
        Ok(response);
        return Assert.IsType<T>(JsonSerializer.Deserialize(response.PayloadJson!, type));
    }

    private sealed class Supervisor : IPeerAuthenticator, IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly RootSupervisorCoordinator _coordinator;
        public RootSupervisorCoordinator Coordinator => _coordinator;
        private readonly Task _servers;
        private readonly bool _deleteOnDispose;
        public RootLayout Layout { get; }
        public RootFilesystem Files { get; }
        public FakeTimeProvider Clock { get; } = new();
        public RuntimeStub Runtime { get; }

        public Supervisor(string? rootPrefix = null, bool deleteOnDispose = true, ISystemProxyBackend? proxyBackend = null)
        {
            _deleteOnDispose = deleteOnDispose;
            Layout = new(rootPrefix ?? "/tmp/sb-" + Guid.NewGuid().ToString("N")[..16]);
            Files = new(Layout.RootPrefix);
            Files.EnsureDirectory(Layout.RunRootDaemonDir);
            Files.EnsureDirectory(Layout.RunRootLocalDir);
            Runtime = new(proxyBackend is null ? null : new SystemProxyReconciler(proxyBackend, Files), Clock);
            _coordinator = new(Layout, Files, Runtime, Clock);
            _servers = Task.WhenAll(Listen(Layout.DaemonSocketPath, RootDaemon), Listen(Layout.LocalSocketPath, RootLocal));
        }

        private Task Listen(string path, IpcSocketKind kind) =>
            new BoundedUdsServer(path, kind, this, _coordinator.HandleRequestAsync, sandboxRoot: Layout.RootPrefix)
                .RunAsync(_stop.Token);

        public PeerIdentity Authenticate(Socket socket, IpcSocketKind socketKind) =>
            socketKind == RootLocal ? new(501, 123) : new(502, 456);

        public async Task<IpcResponseFrame> SendAsync(IpcCommandKind command, object? body = null,
            IpcSocketKind socket = RootDaemon, IpcSocketKind? encodeFor = null)
        {
            var payload = body is null ? null : JsonSerializer.Serialize(body, body.GetType(), Json);
            var frame = new IpcRequestFrame(1, command, "test", payload);
            // Encode against the permitted socket even when exercising the other server's refusal.
            var bytes = IpcFraming.EncodeRequest(frame, encodeFor ?? socket).Value;
            var path = socket == RootDaemon ? Layout.DaemonSocketPath : Layout.LocalSocketPath;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            limit.CancelAfter(Deadline);
            using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await client.ConnectAsync(new UnixDomainSocketEndPoint(path), limit.Token);
            using var stream = new NetworkStream(client);
            await stream.WriteAsync(bytes, limit.Token);
            var header = new byte[4];
            await stream.ReadExactlyAsync(header, limit.Token);
            var buffer = new byte[IpcFraming.ReadPayloadLength(header, socket).Value];
            await stream.ReadExactlyAsync(buffer, limit.Token);
            var response = IpcFraming.DecodeResponsePayload(buffer, socket).Value;
            Assert.Equal(encodeFor is null ? frame.RequestId : "invalid", response.RequestId);
            return response;
        }

        public async Task<RootStatusResponse> StatusAsync() =>
            Read(await SendAsync(RootGetStatus, socket: RootLocal), Json.RootStatusResponse);

        public string Stage(ReadOnlySpan<byte> bytes)
        {
            Files.EnsureDirectory(Layout.StagingDir);
            var path = Path.Combine(Layout.StagingDir, "source");
            Files.PlaceFileAtomically(path, bytes);
            return path;
        }

        public async Task WaitForWindowAsync(Task<IpcResponseFrame> submit)
        {
            var armed = Clock.WindowArmed.Task;
            if (await Task.WhenAny(armed, submit).WaitAsync(Deadline) == submit)
            {
                Ok(await submit);
                Assert.Fail("Submission committed before the live verification timer was armed.");
            }
        }

        public async Task CommitAsync(ConfigSubmitRevisionRequest request)
        {
            var submit = SendAsync(ConfigSubmitRevision, request);
            await WaitForWindowAsync(submit);
            Clock.Advance(Window);
            Ok(await submit);
        }

        public void AssertPointers(long active, long lkg)
        {
            Assert.Equal("/private" + Layout.RevisionConfigPath(active), Files.ReadLink(Layout.ActiveConfigPath));
            Assert.Equal("/private" + Layout.RevisionConfigPath(lkg), Files.ReadLink(Layout.LkgConfigPath));
        }

        public async Task AssertRolledBackAsync()
        {
            AssertPointers(1, 1);
            Assert.Equal(Layout.RevisionConfigPath(1), Runtime.ValidatedPath);
            var status = await StatusAsync();
            Assert.Equal(ConfigRevisionPhase.RolledBack, status.RevisionPhase);
            Assert.Equal("RolledBack", status.LastOutcome?.LastOutcome);
            Assert.Equal(EnginePhase.Running, status.EnginePhase);
            Assert.Equal(1, status.ActiveRevision);
            Assert.Null(status.InFlightRevision);
        }

        public async ValueTask DisposeAsync()
        {
            Runtime.ReleaseValidation.TrySetResult();
            _stop.Cancel();
            try
            {
                await _servers.WaitAsync(Deadline);
            }
            finally
            {
                try
                {
                    await _coordinator.DisposeAsync().AsTask().WaitAsync(Deadline);
                }
                finally
                {
                    _stop.Dispose();
                    if (_deleteOnDispose && Directory.Exists(Layout.RootPrefix))
                    {
                        Directory.Delete(Layout.RootPrefix, recursive: true);
                    }
                }
            }
        }
    }

    private sealed class RuntimeStub(SystemProxyReconciler? proxyReconciler = null, TimeProvider? clock = null) : IRootRuntimeServices, IRootEngineController
    {
        private static readonly UnavailableError ControllerError = new("synthetic adapter message", "synthetic detail");
        private readonly SystemProxyReconciler? _proxyReconciler = proxyReconciler;
        private readonly TimeProvider _clock = clock ?? TimeProvider.System;
        private long _generation;
        public event Action<long, int>? EngineProcessExited;
        public IRootEngineController Controller => this;
        public List<string> Calls { get; } = [];
        public string ObservedDigest { get; set; } = First;
        public int? Pid { get; private set; }
        public int VersionChecks { get; private set; }
        public bool FailController { get; set; }
        public bool FailNextVersion { get; set; }
        public string? ReloadedPath { get; private set; }
        public string? ValidatedPath { get; private set; }
        public bool BlockValidation { get; set; }
        public TaskCompletionSource Validating { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseValidation { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TunnelHandle? Tunnel { get; private set; }
        public DnsHandle? Dns { get; private set; }
        public bool Draining { get; set; } = true;
        public string? TunnelDevice { get; set; } = "utun43";
        public int TransientTunnelDeviceMisses { get; set; }
        public bool FailVerifyTunnelInterface { get; set; }
        public bool FailVerifyProxyListeners { get; set; }
        public int TransientListenerMisses { get; set; }
        public bool ThrowOnGetTunnelDevice { get; set; }
        public UnitResult ActiveAssetVerifyResult { get; set; } = UnitResult.Success();
        public bool FailNextApplySystemProxy { get; set; }
        public bool FailRestoreSystemProxy { get; set; }
        public string? UnresolvedRestoreService { get; set; }
        public bool FailNextDnsUpdate { get; set; }
        public bool FailNextDnsUpdateAfterWrite { get; set; }
        public Action? OnBeforeDnsUpdate { get; set; }
        public Action<Action<long>>? OnTunnelDispose { get; set; }
        public bool FailNextGuardRouteUpdate { get; set; }
        public (int Skip, int FailCount) FailNextGuardRouteUpdatesAfter { get; set; }
        public PrimaryGateways Gateways { get; set; } = new(new PrimaryGateway("192.0.2.1", 4, "en0"), new PrimaryGateway("2001:db8::1", 4, "en0"));
        public bool ProxyApplied { get; private set; }
        public int? AppliedHttpPort { get; private set; }
        public int? AppliedSocksPort { get; private set; }
        public int ApplyCount { get; private set; }
        public int RestoreCount { get; private set; }
        public (string Group, string Proxy)? Selection { get; private set; }
        public (string Exit, string Url, TimeSpan Timeout)? Probe { get; private set; }

        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes,
            Action<long> onDropped)
        {
            Calls.Add("tunnel");
            Tunnel = new(Draining, Calls, blockIpv6, guardRoutes, () =>
            {
                if (FailNextGuardRouteUpdate)
                {
                    return true;
                }

                if (FailNextGuardRouteUpdatesAfter.FailCount > 0)
                {
                    if (FailNextGuardRouteUpdatesAfter.Skip > 0)
                    {
                        FailNextGuardRouteUpdatesAfter = (FailNextGuardRouteUpdatesAfter.Skip - 1, FailNextGuardRouteUpdatesAfter.FailCount);
                        return false;
                    }

                    FailNextGuardRouteUpdatesAfter = (0, FailNextGuardRouteUpdatesAfter.FailCount - 1);
                    return true;
                }

                return false;
            }, () => OnTunnelDispose?.Invoke(onDropped));
            return Result.Success<IGuardTunnelHandle>(Tunnel);
        }

        public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address)
        {
            Calls.Add($"verify-tun:{engineInterfaceName}={expectedIpv4Address}");
            if (FailVerifyTunnelInterface || string.Equals(engineInterfaceName, guardInterfaceName, StringComparison.Ordinal))
            {
                return new SecurityViolationError("Synthetic kernel verification rejected the engine tunnel.");
            }

            return UnitResult.Success();
        }

        public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort)
        {
            Calls.Add($"verify-listeners:{enginePid}:{httpPort}:{socksPort}");
            if (TransientListenerMisses > 0)
            {
                TransientListenerMisses--;
                return new UnavailableError("Synthetic engine proxy listener is not ready yet.");
            }

            if (FailVerifyProxyListeners)
            {
                return new UnavailableError("Synthetic engine proxy listener verification failed.");
            }

            return UnitResult.Success();
        }

        public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName)
        {
            Calls.Add("gateways");
            return Gateways;
        }

        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4)
        {
            Calls.Add("dns:" + dnsTargetIpv4);
            Dns = new(dnsTargetIpv4, Calls, () =>
            {
                if (FailNextDnsUpdateAfterWrite)
                {
                    FailNextDnsUpdateAfterWrite = false;
                    return DnsUpdateFailureMode.FailAfterWrite;
                }

                if (FailNextDnsUpdate)
                {
                    FailNextDnsUpdate = false;
                    return DnsUpdateFailureMode.FailBeforeWrite;
                }

                return DnsUpdateFailureMode.None;
            }, () => OnBeforeDnsUpdate?.Invoke());
            return Result.Success<ISessionDnsHandle>(Dns);
        }

        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation)
        {
            if (FailNextApplySystemProxy)
            {
                FailNextApplySystemProxy = false;
                ProxyApplied = true;
                return new UnavailableError("Synthetic post-commit system proxy readback failure.");
            }

            if (_proxyReconciler is not null)
            {
                try
                {
                    _proxyReconciler.Apply(httpPort, socksPort, bypassHosts, generation, _clock);
                    ProxyApplied = true;
                    AppliedHttpPort = httpPort;
                    AppliedSocksPort = socksPort;
                    ApplyCount++;
                    return UnitResult.Success();
                }
                catch (IOException)
                {
                    return new UnavailableError("System proxy reconciler failed.");
                }
            }

            // Enforce SystemProxyReconciler's strict single-journal invariant so consecutive applies must restore first.
            if (ProxyApplied)
            {
                return new UnavailableError("Existing system proxy journal present.");
            }

            ProxyApplied = true;
            AppliedHttpPort = httpPort;
            AppliedSocksPort = socksPort;
            ApplyCount++;
            return UnitResult.Success();
        }

        public Result<SystemProxyRestoreReport> RestoreSystemProxy()
        {
            RestoreCount++;
            if (FailRestoreSystemProxy)
            {
                return new UnavailableError("Synthetic system proxy restore failure.");
            }

            if (UnresolvedRestoreService is { } unresolved)
            {
                return new SystemProxyRestoreReport(0, [], [new ProxyService("office", unresolved)]);
            }

            if (_proxyReconciler is not null)
            {
                var report = _proxyReconciler.Restore(_clock);
                if (report.UnresolvedServices.Count == 0)
                {
                    ProxyApplied = false;
                    AppliedHttpPort = null;
                    AppliedSocksPort = null;
                }

                return report;
            }

            var restored = ProxyApplied ? 1 : 0;
            ProxyApplied = false;
            AppliedHttpPort = null;
            AppliedSocksPort = null;
            return new SystemProxyRestoreReport(restored, [], []);
        }

        public Result<EngineExecutable> ResolveEngineExecutable() => new EngineExecutable("/synthetic/engine", First);

        public Result<string> VerifyEngineBinary(EngineExecutable engine)
        {
            Calls.Add("verify");
            return ObservedDigest;
        }

        public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            Calls.Add("verify-assets");
            return ValueTask.FromResult(ActiveAssetVerifyResult);
        }

        public Result<string?> ResolveVerifiedEngineDigestForGeodata() => Result.Success<string?>(null);

        public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(GeodataKind kind, ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) =>
            ValueTask.FromResult(Result.Success<string?>(null));

        public async ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
            string expectedProviderRootPath, string geodataDir, CancellationToken ct)
        {
            Calls.Add("validate");
            ValidatedPath = stagedConfigPath;
            if (BlockValidation)
            {
                Validating.TrySetResult();
                await ReleaseValidation.Task.WaitAsync(ct);
            }

            return UnitResult.Success();
        }

        public ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null,
            bool allowPendingTransition = false, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            Calls.Add("start");
            _generation = generation;
            Pid = checked(1000 + (int)generation);
            return ValueTask.FromResult<Result<int>>(Pid.Value);
        }

        public UnitResult SendSigTerm(int pid)
        {
            Calls.Add("term");
            if (Pid != pid)
            {
                return new NotFoundError("No such synthetic child.");
            }

            Pid = null;
            EngineProcessExited?.Invoke(_generation, 0);
            return UnitResult.Success();
        }

        public void CrashEngine(int exitCode = 1)
        {
            Pid = null;
            EngineProcessExited?.Invoke(_generation, exitCode);
        }

        public UnitResult SendSigKill(int pid) => throw new InvalidOperationException("Unexpected forced termination.");

        public ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath,
            CancellationToken cancellationToken = default)
        {
            Calls.Add("reload");
            ReloadedPath = expectedActiveConfigPath;
            return ValueTask.FromResult(UnitResult.Success());
        }

        public ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken = default)
        {
            Calls.Add("version");
            VersionChecks++;
            var fail = FailController || FailNextVersion;
            FailNextVersion = false;
            return ValueTask.FromResult<Result<string>>(fail ? ControllerError : "1.19.0");
        }

        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(
            CancellationToken cancellationToken = default)
        {
            if (FailController)
            {
                throw new IOException("synthetic adapter exception");
            }

            IReadOnlyDictionary<string, IReadOnlyList<string>> groups =
                new Dictionary<string, IReadOnlyList<string>> { ["office"] = ["east", "west"] };
            return ValueTask.FromResult(Result.Success(groups));
        }

        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName,
            CancellationToken cancellationToken = default)
        {
            Selection = (groupName, proxyName);
            return ValueTask.FromResult<UnitResult>(FailController ? ControllerError : UnitResult.Success());
        }

        public ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken = default)
        {
            Calls.Add("tun-device");
            if (ThrowOnGetTunnelDevice)
            {
                throw new IOException("synthetic controller throw");
            }

            if (FailController)
            {
                return ValueTask.FromResult<Result<string?>>(ControllerError);
            }

            if (TransientTunnelDeviceMisses > 0)
            {
                TransientTunnelDeviceMisses--;
                return ValueTask.FromResult(Result.Success<string?>(null));
            }

            return ValueTask.FromResult(Result.Success(TunnelDevice));
        }

        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Probe = (exitName, testUrl, timeout);
            return ValueTask.FromResult<Result<int>>(FailController ? ControllerError : 42);
        }
    }

    private sealed class TunnelHandle(bool draining, List<string> calls, bool initialBlockIpv6,
        IReadOnlyList<RoutePrefix> initialGuardRoutes, Func<bool> failNextGuardUpdate, Action? onDispose = null) : IGuardTunnelHandle
    {
        public string InterfaceName => "utun42";
        public uint InterfaceIndex => 42;
        public long DroppedPacketCount => 0;
        public bool IsDraining => draining && !Disposed;
        public bool Disposed { get; private set; }
        public bool SplitRoutesIntact { get; set; } = true;
        public bool BlockIpv6 { get; private set; } = initialBlockIpv6;
        public IReadOnlyList<RoutePrefix> InstalledGuardRoutes { get; private set; } = initialGuardRoutes.ToArray();
        public int GuardRouteUpdateCount { get; private set; }
        public int InstallCount { get; private set; }
        public int RemoveCount { get; private set; }
        public string? InstalledEngineInterface { get; private set; }
        public IReadOnlyList<RoutePrefix> InstalledEngineRoutes { get; private set; } = [];
        public IReadOnlyList<RoutePrefix> InstalledExcludeRoutes { get; private set; } = [];
        public string? InstalledIpv4Gateway { get; private set; }
        public string? InstalledIpv6Gateway { get; private set; }
        public ushort InstalledIpv4InterfaceIndex { get; private set; }
        public ushort InstalledIpv6InterfaceIndex { get; private set; }
        public void Dispose()
        {
            if (Disposed)
            {
                return;
            }

            Disposed = true;
            onDispose?.Invoke();
        }
        public bool VerifyEngineSplitRoutes() => InstalledEngineInterface is not null && SplitRoutesIntact;

        public void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes)
        {
            calls.Add($"update-guard-routes:{blockIpv6}:{guardRoutes.Count}");
            if (failNextGuardUpdate())
            {
                throw new IOException("Synthetic guard route update failure.");
            }

            GuardRouteUpdateCount++;
            BlockIpv6 = blockIpv6;
            InstalledGuardRoutes = guardRoutes.ToArray();
        }

        public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
            IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
            ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0)
        {
            calls.Add("split-routes:" + engineInterfaceName);
            InstallCount++;
            InstalledEngineInterface = engineInterfaceName;
            InstalledEngineRoutes = engineRoutes.ToArray();
            InstalledExcludeRoutes = excludeRoutes.ToArray();
            InstalledIpv4Gateway = primaryIpv4Gateway;
            InstalledIpv6Gateway = primaryIpv6Gateway;
            InstalledIpv4InterfaceIndex = primaryIpv4InterfaceIndex;
            InstalledIpv6InterfaceIndex = primaryIpv6InterfaceIndex;
        }

        public void RemoveEngineSplitRoutes()
        {
            if (InstalledEngineInterface is not null)
            {
                calls.Add("remove-split-routes");
                RemoveCount++;
                InstalledEngineInterface = null;
            }
        }
    }

    private enum DnsUpdateFailureMode { None, FailBeforeWrite, FailAfterWrite }

    private sealed class DnsHandle(string initialTarget, List<string> calls, Func<DnsUpdateFailureMode> failNextUpdate, Action? onBeforeUpdate = null) : ISessionDnsHandle
    {
        public string Key => "synthetic-dns";
        public string CurrentTarget { get; private set; } = initialTarget;
        public int UpdateCount { get; private set; }
        public bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;

        public void UpdateTarget(string dnsTargetIpv4)
        {
            calls.Add("dns-update:" + dnsTargetIpv4);
            onBeforeUpdate?.Invoke();
            var mode = failNextUpdate();
            if (mode == DnsUpdateFailureMode.FailBeforeWrite)
            {
                throw new IOException("Synthetic DNS update failure.");
            }

            if (mode == DnsUpdateFailureMode.FailAfterWrite)
            {
                CurrentTarget = dnsTargetIpv4;
                throw new IOException("Synthetic post-write DNS readback failure.");
            }

            UpdateCount++;
            CurrentTarget = dnsTargetIpv4;
        }
    }

    // Freeze UTC independently so a wall-clock deadline cannot satisfy the monotonic verification window.
    private sealed class FakeTimeProvider : TimeProvider
    {
        private readonly Lock _gate = new();
        private readonly List<OneShot> _timers = [];
        private long _ticks;
        public TaskCompletionSource WindowArmed { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool HasPendingTimers
        {
            get
            {
                lock (_gate)
                {
                    return _timers.Count > 0;
                }
            }
        }
        public override DateTimeOffset GetUtcNow() => new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new OneShot(this, callback, state);
            timer.Change(dueTime, period);
            return timer;
        }

        public void Advance(TimeSpan elapsed)
        {
            OneShot[] due;
            lock (_gate)
            {
                var now = Interlocked.Add(ref _ticks, elapsed.Ticks);
                due = _timers.Where(timer => timer.Due <= now).ToArray();
                _timers.RemoveAll(timer => timer.Due <= now);
                if (due.Length > 0)
                {
                    WindowArmed = new(TaskCreationOptions.RunContinuationsAsynchronously);
                }
            }

            foreach (var timer in due)
            {
                timer.Fire();
            }
        }

        private sealed class OneShot(FakeTimeProvider owner, TimerCallback callback, object? state) : ITimer
        {
            public long Due { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                if (period != Timeout.InfiniteTimeSpan)
                {
                    throw new NotSupportedException("Expected a one-shot timer.");
                }

                lock (owner._gate)
                {
                    owner._timers.Remove(this);
                    if (dueTime != Timeout.InfiniteTimeSpan)
                    {
                        Due = owner.GetTimestamp() + dueTime.Ticks;
                        owner._timers.Add(this);
                        if (dueTime == Window)
                        {
                            owner.WindowArmed.TrySetResult();
                        }
                    }
                }

                return true;
            }

            public void Fire() => callback(state);

            public void Dispose()
            {
                lock (owner._gate)
                {
                    owner._timers.Remove(this);
                }
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class FakeProxyBackend : ISystemProxyBackend
    {
        public Dictionary<ProxyService, ProxySettings?> Services { get; } = [];
        public HashSet<ProxyService> IgnoreWritesFor { get; } = [];
        public int Commits { get; private set; }
        public bool Locked { get; private set; }

        public void Lock()
        {
            Assert.False(Locked);
            Locked = true;
        }

        public void Unlock()
        {
            Assert.True(Locked);
            Locked = false;
        }

        public IReadOnlyList<ProxyService> ListServices() => Services.Keys.ToArray();

        public ProxySettings? ReadProxySettings(ProxyService service)
        {
            Assert.True(Locked);
            return Services[service];
        }

        public void WriteProxySettings(ProxyService service, ProxySettings? settings)
        {
            Assert.True(Locked);
            if (IgnoreWritesFor.Contains(service))
            {
                return;
            }

            Services[service] = settings is null ? null : new ProxySettings(new(settings.Values));
        }

        public void CommitAndApply()
        {
            Assert.True(Locked);
            Commits++;
        }
    }
}
