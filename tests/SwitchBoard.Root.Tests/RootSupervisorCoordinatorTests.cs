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
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;
using static SwitchBoard.Transport.IpcSocketKind;

namespace SwitchBoard.Root.Tests;

public sealed class RootSupervisorCoordinatorTests
{
    private static readonly RootJsonContext Json = RootJsonContext.Default;
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private static readonly GuardSetConfigRequest Guard = new(GuardMode.GuardTunnel, DnsTargetIpv4: "198.51.100.2");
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
    public async Task GuardAndDnsPrecedeVerifiedStartAndReloadPreservesTheChildUntilRestartAndStop()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        Ok(await rig.SendAsync(EngineStop));
        Ok(await rig.SendAsync(GuardUnseal, socket: RootLocal));
        var runtime = rig.Runtime;
        runtime.Calls.Clear();

        Ok(await rig.SendAsync(GuardSetConfig, Guard));
        Ok(await rig.SendAsync(EngineStart));
        var running = await rig.StatusAsync();
        Assert.Equal(EnginePhase.Running, running.EnginePhase);
        Assert.Equal(GuardPhase.GuardTunnelActive, running.GuardPhase);
        Assert.Equal(1, running.ActiveRevision);
        Assert.Equal(runtime.Pid, running.Pid);
        Assert.True(running.Pid > 0);
        Assert.Equal(["tunnel", "dns:198.51.100.2", "verify", "start", "version", "tun-device", "verify-tun:utun43=198.18.0.1", "split-routes:utun43"], runtime.Calls);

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
        Refused(await rig.SendAsync(GuardSetConfig, Guard), ErrorCode.Unavailable);
        Assert.True(rig.Runtime.Tunnel?.Disposed);
        Refused(await rig.SendAsync(EngineStart), ErrorCode.Unavailable);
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
            Assert.Equal(["verify", "validate", "reload", "tun-device", "verify-tun:utun43=198.18.0.1", "version"], runtime.Calls);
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
        Ok(await rig.SendAsync(GuardSetConfig, Guard));
        Ok(await rig.SendAsync(SystemProxyApply, new SystemProxyApplyRequest(8080, null, ["example.invalid"], 1)));
        var runtime = rig.Runtime;
        var tunnel = Assert.IsType<TunnelHandle>(runtime.Tunnel);
        var dns = Assert.IsType<DnsHandle>(runtime.Dns);
        Assert.True(tunnel.IsDraining);
        Assert.False(dns.Disposed);
        Assert.True(runtime.ProxyApplied);
        runtime.BlockValidation = true;
        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(1).Request);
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
            Assert.Equal(1, runtime.RestoreCount);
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
        Assert.DoesNotContain("start", runtime.Calls);
        Assert.Null(rig.Files.ReadLink(rig.Layout.ActiveConfigPath));
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(1)));
    }

    [Fact]
    public async Task GeodataStatusReportsTheVerifiedSnapshotAndAMismatchCannotReplaceIt()
    {
        await using var rig = new Supervisor();
        var bytes = "synthetic geodata"u8.ToArray();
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
        for (var i = 0; i < 6 && !rig.Clock.WindowArmed.Task.IsCompleted; i++)
        {
            await Task.Delay(15);
            rig.Clock.Advance(TimeSpan.FromMilliseconds(100));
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

        var badMrs = "not-a-zstd-frame"u8.ToArray();
        Refused(await rig.SendAsync(ProviderInstallStaged,
            new ProviderInstallStagedRequest("rule", "bad.mrs", rig.Stage(badMrs), Digest(badMrs))),
            ErrorCode.SecurityViolation);

        Assert.Equal(good, File.ReadAllBytes(installedPath));
        Assert.False(File.Exists(installedPath + ".prev"));
        Assert.False(File.Exists(Path.Combine(rig.Layout.EngineProvidersDir, "proxy", "sub.txt")));
        Assert.False(File.Exists(Path.Combine(rig.Layout.EngineProvidersDir, "rule", "bad.mrs")));
    }

    [Fact]
    public async Task GuardReconfigurationValidatesBeforeTeardownUpdatesPolicyInPlaceAndRefusesActiveEngineTeardown()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1).Request);
        var tunnel = Assert.IsType<TunnelHandle>(rig.Runtime.Tunnel);
        var dns = Assert.IsType<DnsHandle>(rig.Runtime.Dns);

        // Invalid timeout and invalid DNS target must fail BEFORE any teardown.
        Refused(await rig.SendAsync(GuardSetConfig,
            new GuardSetConfigRequest(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, FaultReleaseTimeoutSeconds: 1, BlockIpv6: true, DnsTargetIpv4: "198.18.0.2")),
            ErrorCode.InvalidValue);
        Refused(await rig.SendAsync(GuardSetConfig,
            new GuardSetConfigRequest(GuardMode.GuardTunnel, GuardFaultPolicy.HoldUntilUnseal, FaultReleaseTimeoutSeconds: 30, BlockIpv6: true, DnsTargetIpv4: "0.0.0.0")),
            ErrorCode.InvalidValue);
        Assert.False(tunnel.Disposed);
        Assert.False(dns.Disposed);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);

        // Policy-only change updates in place without tearing down the active utun or DNS.
        Ok(await rig.SendAsync(GuardSetConfig,
            new GuardSetConfigRequest(GuardMode.GuardTunnel, GuardFaultPolicy.ReleaseAfterTimeout, FaultReleaseTimeoutSeconds: 45, BlockIpv6: true, DnsTargetIpv4: "198.18.0.2")));
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.Same(dns, rig.Runtime.Dns);
        Assert.False(tunnel.Disposed);
        Assert.False(dns.Disposed);
        Assert.Equal(GuardPhase.GuardTunnelActive, (await rig.StatusAsync()).GuardPhase);

        // Direct out-of-band mode or IPv6 teardown is refused while the engine is running.
        Refused(await rig.SendAsync(GuardSetConfig,
            new GuardSetConfigRequest(GuardMode.Off, GuardFaultPolicy.HoldUntilUnseal, FaultReleaseTimeoutSeconds: 30, BlockIpv6: false)),
            ErrorCode.Conflict);
        Refused(await rig.SendAsync(GuardSetConfig,
            new GuardSetConfigRequest(GuardMode.GuardTunnel, GuardFaultPolicy.HoldUntilUnseal, FaultReleaseTimeoutSeconds: 30, BlockIpv6: false, DnsTargetIpv4: "198.18.0.2")),
            ErrorCode.Conflict);
        Assert.Same(tunnel, rig.Runtime.Tunnel);
        Assert.False(tunnel.Disposed);
        Assert.Equal("utun43", tunnel.InstalledEngineInterface);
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
        for (var i = 0; i < 6 && !rig.Clock.WindowArmed.Task.IsCompleted; i++)
        {
            await Task.Delay(15);
            rig.Clock.Advance(TimeSpan.FromMilliseconds(100));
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
    }

    private static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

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
        const string secretValue = "synthetic-root-exit-secret";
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
        public PrimaryGateways Gateways { get; set; } = new("192.0.2.1", "2001:db8::1");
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
            Tunnel = new(Draining, Calls);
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
            Dns = new();
            return Result.Success<ISessionDnsHandle>(Dns);
        }

        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation)
        {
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

        public Result<int> StartEngineProcess(EngineExecutable engine, long generation)
        {
            Calls.Add("start");
            _generation = generation;
            Pid = checked(1000 + (int)generation);
            return Pid.Value;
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

    private sealed class TunnelHandle(bool draining, List<string> calls) : IGuardTunnelHandle
    {
        public string InterfaceName => "utun42";
        public uint InterfaceIndex => 42;
        public long DroppedPacketCount => 0;
        public bool IsDraining => draining && !Disposed;
        public bool Disposed { get; private set; }
        public bool SplitRoutesIntact { get; set; } = true;
        public int InstallCount { get; private set; }
        public int RemoveCount { get; private set; }
        public string? InstalledEngineInterface { get; private set; }
        public IReadOnlyList<RoutePrefix> InstalledEngineRoutes { get; private set; } = [];
        public IReadOnlyList<RoutePrefix> InstalledExcludeRoutes { get; private set; } = [];
        public string? InstalledIpv4Gateway { get; private set; }
        public string? InstalledIpv6Gateway { get; private set; }
        public void Dispose() => Disposed = true;
        public bool VerifyEngineSplitRoutes() => InstalledEngineInterface is not null && SplitRoutesIntact;

        public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
            IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway)
        {
            calls.Add("split-routes:" + engineInterfaceName);
            InstallCount++;
            InstalledEngineInterface = engineInterfaceName;
            InstalledEngineRoutes = engineRoutes.ToArray();
            InstalledExcludeRoutes = excludeRoutes.ToArray();
            InstalledIpv4Gateway = primaryIpv4Gateway;
            InstalledIpv6Gateway = primaryIpv6Gateway;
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

    private sealed class DnsHandle : ISessionDnsHandle
    {
        public string Key => "synthetic-dns";
        public bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;
    }

    // Freeze UTC independently so a wall-clock deadline cannot satisfy the monotonic verification window.
    private sealed class FakeTimeProvider : TimeProvider
    {
        private readonly Lock _gate = new();
        private readonly List<OneShot> _timers = [];
        private long _ticks;
        public TaskCompletionSource WindowArmed { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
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
            Services[service] = settings is null ? null : new ProxySettings(new(settings.Values));
        }

        public void CommitAndApply()
        {
            Assert.True(Locked);
            Commits++;
        }
    }
}
