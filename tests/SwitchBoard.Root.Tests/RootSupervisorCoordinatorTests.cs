using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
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
        var request = Revision(1);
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
        await rig.CommitAsync(Revision(1));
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
        Assert.Equal(["tunnel", "dns:198.51.100.2", "verify", "start", "version"], runtime.Calls);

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
        Assert.Equal(["term", "verify", "start", "version"], runtime.Calls);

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

    [Theory]
    [InlineData("external-controller: 198.51.100.1:9090")]
    [InlineData("secret: example.invalid")]
    public async Task ForbiddenConfigurationNeverReachesOfflineValidationOrChangesTheActiveRevision(string field)
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1));
        rig.Runtime.Calls.Clear();
        var request = Revision(2, extra: field + "\n");
        Refused(await rig.SendAsync(ConfigSubmitRevision, request), ErrorCode.ValidationFailed);
        Assert.Empty(rig.Runtime.Calls);
        Assert.False(Directory.Exists(rig.Layout.RevisionDir(2)));
        rig.AssertPointers(1, 1);
        Assert.Equal(Revision(1).CompiledYaml, File.ReadAllText(rig.Layout.ActiveConfigPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyLiveHealthAcrossFifteenMonotonicSecondsCommitsTheStagedRevision(bool restart)
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1));
        var previous = await rig.StatusAsync();
        var runtime = rig.Runtime;
        runtime.Calls.Clear();
        runtime.BlockValidation = true;
        var request = Revision(2, restart);
        var submit = rig.SendAsync(ConfigSubmitRevision, request);
        await runtime.Validating.Task.WaitAsync(Deadline);
        rig.AssertPointers(1, 1);
        Assert.Equal(["verify", "validate"], runtime.Calls);
        Assert.Equal(rig.Layout.RevisionConfigPath(2), runtime.ValidatedPath);
        Assert.Equal(request.CompiledYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(2)));
        Assert.Equal(request.ContentDigest, File.ReadAllText(Path.Combine(rig.Layout.RevisionDir(2), "sha256")));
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
            Assert.Equal(["verify", "validate", "term", "verify", "start", "version", "version"], runtime.Calls);
        }
        else
        {
            Assert.Equal(previous.Pid, applying.Pid);
            Assert.Equal(["verify", "validate", "reload", "version"], runtime.Calls);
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
        Assert.Equal(Revision(1).CompiledYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(1)));
    }

    [Fact]
    public async Task FailedFinalHealthCheckRestoresAndRevalidatesTheLastCommittedRevision()
    {
        await using var rig = new Supervisor();
        await rig.CommitAsync(Revision(1));
        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(2));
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
        await rig.CommitAsync(Revision(1));
        await rig.CommitAsync(Revision(2));
        rig.AssertPointers(2, 2);
        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(), RootLocal));
        await rig.AssertRolledBackAsync();
        var replacement = Revision(2, extra: "ipv6: false\n");
        Refused(await rig.SendAsync(ConfigSubmitRevision, replacement), ErrorCode.Conflict);
        Assert.Equal(Revision(2).CompiledYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(2)));
        rig.AssertPointers(1, 1);
    }

    [Fact]
    public async Task PruningRetainsTwentyRevisionsIncludingTheActiveAndPreviousGoodSelections()
    {
        await using var rig = new Supervisor();
        for (var revision = 1; revision <= 22; revision++)
        {
            await rig.CommitAsync(Revision(revision));
        }

        var status = await rig.StatusAsync();
        Assert.Equal(22, status.ActiveRevision);
        Assert.Equal(21, status.PreviousGoodRevision);
        rig.AssertPointers(22, 22);
        Assert.Equal(Enumerable.Range(3, 20).Select(n => rig.Layout.RevisionDir(n)).Order(),
            Directory.GetDirectories(rig.Layout.RevisionsDir).Order());
        Assert.Equal(Revision(21).CompiledYaml, File.ReadAllText(rig.Layout.RevisionConfigPath(21)));

        // Force previous-good outside the newest twenty so a simple numeric cutoff would lose it.
        Ok(await rig.SendAsync(ConfigRollback, new ConfigRollbackRequest(3), RootLocal));
        await rig.CommitAsync(Revision(23) with { ExpectedActiveRevision = 3 });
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
        var submit = rig.SendAsync(ConfigSubmitRevision, Revision(1));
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
    [InlineData("proxy", "proxies:\n  - name: example.invalid\n")]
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

    private static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static ConfigSubmitRevisionRequest Revision(int number, bool restart = false, string extra = "")
    {
        var yaml = FormattableString.Invariant($"geo-auto-update: false\nmixed-port: {8000 + number}\n{extra}");
        return new(number, number - 1, Digest(Encoding.UTF8.GetBytes(yaml)), yaml, restart);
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
        public RootLayout Layout { get; } = new("/tmp/sb-" + Guid.NewGuid().ToString("N")[..16]);
        public RootFilesystem Files { get; }
        public FakeTimeProvider Clock { get; } = new();
        public RuntimeStub Runtime { get; } = new();

        public Supervisor()
        {
            Files = new(Layout.RootPrefix);
            Files.EnsureDirectory(Layout.RunRootDaemonDir);
            Files.EnsureDirectory(Layout.RunRootLocalDir);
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
                    Directory.Delete(Layout.RootPrefix, recursive: true);
                }
            }
        }
    }

    private sealed class RuntimeStub : IRootRuntimeServices, IRootEngineController
    {
        private static readonly UnavailableError ControllerError = new("synthetic adapter message", "synthetic detail");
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
        public bool ProxyApplied { get; private set; }
        public int RestoreCount { get; private set; }
        public (string Group, string Proxy)? Selection { get; private set; }
        public (string Exit, string Url, TimeSpan Timeout)? Probe { get; private set; }

        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes,
            Action<long> onDropped)
        {
            Calls.Add("tunnel");
            Tunnel = new(Draining);
            return Result.Success<IGuardTunnelHandle>(Tunnel);
        }

        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4)
        {
            Calls.Add("dns:" + dnsTargetIpv4);
            Dns = new();
            return Result.Success<ISessionDnsHandle>(Dns);
        }

        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation)
        {
            ProxyApplied = true;
            return UnitResult.Success();
        }

        public Result<SystemProxyRestoreReport> RestoreSystemProxy()
        {
            RestoreCount++;
            var restored = ProxyApplied ? 1 : 0;
            ProxyApplied = false;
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

        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Probe = (exitName, testUrl, timeout);
            return ValueTask.FromResult<Result<int>>(FailController ? ControllerError : 42);
        }
    }

    private sealed class TunnelHandle(bool draining) : IGuardTunnelHandle
    {
        public string InterfaceName => "utun42";
        public uint InterfaceIndex => 42;
        public long DroppedPacketCount => 0;
        public bool IsDraining => draining && !Disposed;
        public bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;

        public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
            IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway) =>
            throw new NotSupportedException();

        public void RemoveEngineSplitRoutes() => throw new NotSupportedException();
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
}
