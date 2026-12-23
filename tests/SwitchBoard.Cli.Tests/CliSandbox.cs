using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli.Tests;

internal sealed class CliSandbox : IAsyncDisposable
{
    private readonly CliDirectory _directory = new();
    private readonly TestClock _clock = new();
    private readonly TestEngine _engine = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _servers = [];
    private RootSupervisorCoordinator? _root;
    private X509Certificate2? _leaf;
    private SwitchBoardDaemonHost? _host;

    private CliSandbox() => Layout = new(_directory.Root);

    public RootLayout Layout { get; }
    public int HttpsPort => _host!.BoundHttpsPort;
    public int Restores => _engine.Restores;

    public Task<CliResult> RunAsync(params string[] args) =>
        CliResult.RunAsync(new SwitchBoardCliApp(clock: _clock), ["--sandbox-root", Layout.RootPrefix, .. args]);

    public static async Task<CliSandbox> StartAsync(IRootRuntimeServices? engine = null)
    {
        var sandbox = new CliSandbox();
        try
        {
            await sandbox.StartServersAsync(engine);
            return sandbox;
        }
        catch
        {
            await sandbox.DisposeAsync();
            throw;
        }
    }

    private async Task StartServersAsync(IRootRuntimeServices? engine)
    {
        var files = new RootFilesystem(Layout.RootPrefix);
        files.EnsureDirectory(Layout.RunRootDaemonDir);
        files.EnsureDirectory(Layout.RunRootLocalDir);
        _root = new(Layout, files, engine ?? _engine, _clock, liveVerifyDuration: TimeSpan.Zero);
        var peers = new SandboxPeer();
        await ListenAsync(Layout.DaemonSocketPath, IpcSocketKind.RootDaemon);
        await ListenAsync(Layout.LocalSocketPath, IpcSocketKind.RootLocal);

        using var certificates = ScopedRootCaGenerator.Generate(_clock);
        _leaf = certificates.LeafCertificate.CopyWithPrivateKey(certificates.LeafKey);
        var options = new DaemonOptions
        {
            SandboxRoot = Layout.RootPrefix,
            Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(Layout.RootPrefix, _clock),
            HttpsPort = 0,
            OverrideCertificate = _leaf,
        };
        var mac = new TestMac(_clock);
        var runtime = SwitchBoardRuntime.CreateForTesting(options.Runtime, new(
            Routes: mac, Interfaces: mac, Probe: mac, VersionProvider: mac, PostureSources: [], WatchedSetSources: [mac]));
        _host = new(options, runtime);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = await _host.StartAsync(timeout.Token);
        Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Code.ToString() : null);

        async Task ListenAsync(string path, IpcSocketKind kind)
        {
            var listener = new BoundedUdsServer(path, kind, peers, _root.HandleRequestAsync, sandboxRoot: Layout.RootPrefix);
            var server = listener.RunAsync(_stop.Token);
            _servers.Add(server);
            if (server.IsCompleted) await server;
        }
    }

    public async Task StopDaemonAsync()
    {
        if (_host is null) return;
        await _host.DisposeAsync();
        _host = null;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await StopDaemonAsync();
        }
        finally
        {
            _leaf?.Dispose();
            _stop.Cancel();
            try { await Task.WhenAll(_servers).WaitAsync(TimeSpan.FromSeconds(5)); }
            finally
            {
                _stop.Dispose();
                try
                {
                    if (_root is not null) await _root.DisposeAsync();
                }
                finally { _directory.Dispose(); }
            }
        }
    }

    // Mirror Root's sandbox policy. Both private sockets require the rehearsal owner's kernel credentials.
    private sealed class SandboxPeer : IPeerAuthenticator
    {
        private readonly MacPeerAuthenticator _credentials = new(ControlPeerAuthenticator.GetEffectiveUid());
        public PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind) =>
            _credentials.Authenticate(socket, IpcSocketKind.RootDaemon);
    }

    private sealed class TestMac(TimeProvider clock) : IRouteSurveyGateway, IPrimaryInterfaceObserver,
        IDirectPathProbe, IRunningMacOsVersionProvider, IWatchedSetSource
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
        public string Name => "Fixture";
        public string Source => Name;
        public WatchedSet Set => WatchedSet.LaunchItems;
        public VerifiedVersions VerifiedOn => VerifiedVersions.Of("27", "27");

        public ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SetReading.Of(Set,
                [new(MemberIdentity.Create("com.example.fixture").Value, Fingerprint.Of("fixture"u8))],
                Source, atUtc, "One synthetic launch item"));

        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(int maxRoutes, CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<RouteSurveySnapshot>>(new RouteSurveySnapshot(clock.GetUtcNow(), "en7", false,
                [new("0.0.0.0/0", "192.0.2.1", "en7", "UG", true, false)]));

        public ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<PrimaryInterfaceSnapshot>>(new PrimaryInterfaceSnapshot(clock.GetUtcNow(), "en7", "test", true, []));

        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(TimeSpan timeout, CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<ProbeOutcome>>(ProbeOutcome.Inconclusive);
    }

    // Only unseal and shutdown need an engine service. No child process or machine settings are touched.
    private sealed class TestEngine : IRootRuntimeServices
    {
        public int Restores { get; private set; }
        public Result<SystemProxyRestoreReport> RestoreSystemProxy()
        {
            Restores++;
            return new SystemProxyRestoreReport(0, [], []);
        }

        public event Action<long, int>? EngineProcessExited { add { } remove { } }
        public IRootEngineController Controller => throw new NotSupportedException();
        public Result<EngineExecutable> ResolveEngineExecutable() => throw new NotSupportedException();
        public Result<string> VerifyEngineBinary(EngineExecutable engine) => throw new NotSupportedException();
        public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) => throw new NotSupportedException();
        public Result<string?> ResolveVerifiedEngineDigestForGeodata() => throw new NotSupportedException();
        public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(SwitchBoard.Network.Contracts.Configuration.GeodataKind kind,
            ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
            string expectedProviderRootPath, string geodataDir, CancellationToken ct) => throw new NotSupportedException();
        public ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) => throw new NotSupportedException();
        public UnitResult SendSigTerm(int pid) => throw new NotSupportedException();
        public UnitResult SendSigKill(int pid) => throw new NotSupportedException();
        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
            throw new NotSupportedException();
        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped) =>
            throw new NotSupportedException();
        public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address) =>
            throw new NotSupportedException();
        public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort) =>
            throw new NotSupportedException();
        public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
            throw new NotSupportedException();
        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) => throw new NotSupportedException();
    }
}
