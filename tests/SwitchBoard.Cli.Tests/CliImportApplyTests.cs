using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli.Tests;

public sealed class CliImportApplyTests
{
    private const string Legacy = "mode: rule\nrules:\n  - MATCH,DIRECT\n";

    [Theory]
    [InlineData(null)]
    [InlineData("Legacy cutover")]
    public async Task ApplySendsTheLegacyTextAndRevisionOptionsInOneDaemonRequest(string? summary)
    {
        using var directory = new CliDirectory();
        var path = WriteConfig(directory.Root, Legacy);
        var transport = new RecordingTransport();
        string[] options = summary is null ? [] : ["--summary", summary, "--expected-revision", "0"];
        (await transport.ImportAsync(path, ["--apply", .. options])).Success();

        var call = Assert.Single(transport.Calls);
        Assert.Equal(IpcSocketKind.DaemonControl, call.Socket);
        Assert.Equal(IpcCommandKind.ConfigImportApply, call.Request.Command);
        var payload = JsonSerializer.Deserialize<JsonElement>(Assert.IsType<string>(call.Request.PayloadJson));
        Assert.Equal(Legacy, payload.GetProperty("rawEngineConfigPayload").GetString());
        Assert.Equal(summary ?? "CLI import apply", payload.GetProperty("summary").GetString());
        if (summary is null)
            Assert.False(payload.TryGetProperty("expectedActiveRevision", out _));
        else
            Assert.Equal(0, payload.GetProperty("expectedActiveRevision").GetInt64());
    }

    [Theory]
    [InlineData("--summary", "x")]
    [InlineData("--expected-revision", "0")]
    public async Task PreviewRefusesApplyOptionsBeforeIpc(string option, string value)
    {
        using var directory = new CliDirectory();
        var transport = new RecordingTransport();
        var result = await transport.ImportAsync(WriteConfig(directory.Root, Legacy), option, value);
        result.AssertFailure(2, "Usage: switchboard network config import FILE [--apply] [--start] [--summary TEXT] [--expected-revision N]");
        Assert.Empty(transport.Calls);
    }

    [Fact]
    public async Task PreviewRefusesStartWithoutApplyBeforeIpc()
    {
        using var directory = new CliDirectory();
        var transport = new RecordingTransport();
        var result = await transport.ImportAsync(WriteConfig(directory.Root, Legacy), "--start");
        result.AssertFailure(2, "Usage: switchboard network config import FILE [--apply] [--start] [--summary TEXT] [--expected-revision N]");
        Assert.Empty(transport.Calls);
    }

    [Fact]
    public async Task ApplyRefusesAnOversizedEncodedFrameBeforeIpc()
    {
        using var directory = new CliDirectory();
        const int limit = IpcSocketPolicy.DaemonControlMaxFrameBytes;
        Assert.Equal(1024 * 1024, limit);
        // Each newline takes two bytes in the payload and three in the encoded request.
        var path = WriteConfig(directory.Root, new string('\n', limit / 3 + 1));
        var transport = new RecordingTransport();
        (await transport.ImportAsync(path, "--apply")).AssertFailure(1,
            "Encoded configuration exceeds the 1 MiB control.sock frame limit.");
        Assert.Empty(transport.Calls);
    }

    [Fact]
    public async Task ApplyCommitsTheExitPasswordPrivatelyOnRootAndStripsLegacyControllerSettings()
    {
        await using var sandbox = await CliSandbox.StartAsync(new SyntheticEngine());
        var password = $"synthetic-ss-{Guid.NewGuid():N}";
        var secret = $"synthetic-controller-{Guid.NewGuid():N}";
        var path = WriteConfig(sandbox.Layout.RootPrefix, $"""
            external-controller: 127.0.0.1:9090
            secret: {secret}
            proxies:
              - name: Example
                type: ss
                server: proxy.example.test
                port: 8388
                cipher: aes-256-gcm
                password: {password}
            rules:
              - MATCH,Example
            """);

        var applied = PublicJson(await sandbox.RunAsync("network", "config", "import", path,
            "--apply", "--summary", "CLI legacy cutover", "--json"));
        Assert.Equal("Committed", applied.GetProperty("outcome").GetString());
        Assert.Equal(1, applied.GetProperty("activeRevision").GetInt64());

        var shown = PublicJson(await sandbox.RunAsync("network", "config", "show", "--json"));
        Assert.Equal(1, shown.GetProperty("activeRevision").GetInt64());
        Assert.Equal(1, shown.GetProperty("exitCount").GetInt32());

        var compiled = File.ReadAllText(sandbox.Layout.RevisionConfigPath(1));
        Assert.True(compiled.Contains($"    password: \"{password}\"\n", StringComparison.Ordinal));
        Assert.False(compiled.Contains(secret, StringComparison.Ordinal));
        Assert.False(compiled.Contains("127.0.0.1:9090", StringComparison.Ordinal));

        JsonElement PublicJson(CliResult result)
        {
            // Keep both credentials out of assertion diagnostics even if the CLI leaks one.
            foreach (var stream in new[] { result.Output, result.Error })
            {
                Assert.False(stream.Contains(password, StringComparison.Ordinal));
                Assert.False(stream.Contains(secret, StringComparison.Ordinal));
            }
            return result.Json();
        }
    }

    [Fact]
    public async Task ForbiddenListenerIsReportedWithoutReplacingTheCommittedRevision()
    {
        await using var sandbox = await CliSandbox.StartAsync(new SyntheticEngine());
        var path = WriteConfig(sandbox.Layout.RootPrefix, Legacy);
        var initial = (await sandbox.RunAsync("network", "config", "import", path, "--apply", "--json")).Json();
        Assert.Equal("Committed", initial.GetProperty("outcome").GetString());
        Assert.Equal(1, initial.GetProperty("activeRevision").GetInt64());

        File.WriteAllText(path, "tproxy-port: 7893\n" + Legacy);
        var rejected = await sandbox.RunAsync("network", "config", "import", path, "--apply");
        rejected.AssertFailure(1, "InvalidValue: Forbidden listener 'tproxy-port' at line 1.");
        var shown = (await sandbox.RunAsync("network", "config", "show", "--json")).Json();
        Assert.Equal(1, shown.GetProperty("activeRevision").GetInt64());
    }

    [Fact]
    public async Task ApplyWithStartSucceedsWhenRealCoordinatorLeavesEngineRunning()
    {
        await using var sandbox = await CliSandbox.StartAsync(new SyntheticEngine());
        var path = WriteConfig(sandbox.Layout.RootPrefix, Legacy);
        var result = await sandbox.RunAsync("network", "config", "import", path, "--apply", "--start");
        var output = result.Success();
        Assert.Contains("Committed", output, StringComparison.Ordinal);
        Assert.Contains("Engine running.", output, StringComparison.Ordinal);
    }

    private static string WriteConfig(string root, string yaml)
    {
        var path = Path.Combine(root, "synthetic.yaml");
        File.WriteAllText(path, yaml);
        return path;
    }

    private sealed class RecordingTransport : IIpcTransport
    {
        public List<(IpcSocketKind Socket, IpcRequestFrame Request)> Calls { get; } = [];

        public Task<CliResult> ImportAsync(string path, params string[] options) =>
            CliResult.RunAsync(new(this, new TestClock()), ["network", "config", "import", path, .. options]);

        public Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
            IpcRequestFrame request, CancellationToken ct = default)
        {
            Calls.Add((socket, request));
            return Task.FromResult<Result<IpcResponseFrame>>(new IpcResponseFrame(request.ProtocolVersion,
                request.RequestId, true, "{}"));
        }
    }

    // Root stages and verifies the real revision in the sandbox. No process or machine settings are touched.
    private sealed class SyntheticEngine : IRootRuntimeServices, IRootEngineController
    {
        private long _generation;
        public event Action<long, int>? EngineProcessExited;
        public IRootEngineController Controller => this;
        public Result<EngineExecutable> ResolveEngineExecutable() => new EngineExecutable("/fixture/engine", new string('a', 64));
        public Result<string> VerifyEngineBinary(EngineExecutable engine) => engine.Sha256Hex;
        public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) =>
            ValueTask.FromResult(UnitResult.Success());
        public Result<string?> ResolveVerifiedEngineDigestForGeodata() => Result.Success<string?>(null);
        public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(SwitchBoard.Network.Contracts.Configuration.GeodataKind kind,
            ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) => ValueTask.FromResult(Result.Success<string?>(null));
        public ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
            string expectedProviderRootPath, string geodataDir, CancellationToken ct) => ValueTask.FromResult(UnitResult.Success());

        public ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default)
        {
            _generation = generation;
            return ValueTask.FromResult<Result<int>>(1234);
        }

        public UnitResult SendSigTerm(int pid)
        {
            EngineProcessExited?.Invoke(_generation, 0);
            return UnitResult.Success();
        }

        public ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<string>>("1.19.0");
        public ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(Result.Success<string?>("utun43"));
        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes,
            Action<long> onDropped) => new Tunnel();
        public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address) =>
            string.Equals(engineInterfaceName, guardInterfaceName, StringComparison.Ordinal)
                ? new SecurityViolationError("Engine interface collides with guard tunnel.")
                : UnitResult.Success();
        public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort) => UnitResult.Success();
        public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
            new PrimaryGateways("192.0.2.1", "2001:db8::1");
        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
            UnitResult.Success();
        public Result<SystemProxyRestoreReport> RestoreSystemProxy() => new SystemProxyRestoreReport(0, [], []);
        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) => new Dns();
        public UnitResult SendSigKill(int pid) => throw new NotSupportedException();
        public ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(
            CancellationToken cancellationToken) => throw new NotSupportedException();
        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout,
            CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class Dns : ISessionDnsHandle
    {
        public string Key => "fixture";
        public void UpdateTarget(string dnsTargetIpv4) { }
        public void Dispose() { }
    }

    private sealed class Tunnel : IGuardTunnelHandle
    {
        public string InterfaceName => "utun42";
        public uint InterfaceIndex => 42;
        public long DroppedPacketCount => 0;
        public bool IsDraining { get; private set; } = true;
        public void Dispose() => IsDraining = false;
        public void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes) { }
        public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
            IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
            ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0)
        {
        }
        public bool VerifyEngineSplitRoutes() => true;
        public void RemoveEngineSplitRoutes() { }
    }
}
