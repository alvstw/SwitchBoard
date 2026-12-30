using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Transport;

namespace SwitchBoard.Daemon.Tests;

internal sealed class TestClock : TimeProvider
{
    private long _ticks;
    public override DateTimeOffset GetUtcNow() => new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => Interlocked.Read(ref _ticks);
    public void Advance(TimeSpan duration) => Interlocked.Add(ref _ticks, duration.Ticks);
}

internal sealed class DaemonSandbox : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly RootLayout _layout = new("/private/tmp/sbd-" + Guid.NewGuid().ToString("N")[..14]);
    private RootSupervisorCoordinator? _root;
    private Task _server = Task.CompletedTask;
    private X509Certificate2? _leaf;
    public TestClock Clock { get; } = new();
    public TestEngine Engine { get; } = new();
    private SwitchBoardDaemonHost Host { get; set; } = null!;
    private HttpClient Client { get; set; } = null!;
    public SwitchBoardRuntime Runtime => Host.Runtime;
    public string ControlSocketPath => Host.ControlSocketPath;
    public string StorePath => Path.Combine(_layout.BaseDir, "data/switchboard-3.db");
    public AuditTipAnchor? ReadTip() => new AuditTipAnchorStore(_layout, new(_layout.RootPrefix)).Read();

    // Draft traces must work before any migration, listener or supervisor is available.
    public static DaemonSandbox Offline()
    {
        var sandbox = new DaemonSandbox();
        sandbox.Host = sandbox.CreateHost();
        return sandbox;
    }

    public static async Task<DaemonSandbox> StartAsync(IRouteSurveyGateway? routes = null)
    {
        var sandbox = new DaemonSandbox();
        try
        {
            await sandbox.StartServersAsync(routes);
            return sandbox;
        }
        catch
        {
            await sandbox.DisposeAsync();
            throw;
        }
    }

    private SwitchBoardDaemonHost CreateHost(IRouteSurveyGateway? routes = null)
    {
        var options = new DaemonOptions
        {
            SandboxRoot = _layout.RootPrefix,
            Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(_layout.RootPrefix, Clock),
            HttpsPort = 0,
            OverrideCertificate = _leaf,
        };
        var mac = new TestMac(Clock);
        var runtime = SwitchBoardRuntime.CreateForTesting(options.Runtime, new(
            Routes: routes ?? mac, Interfaces: mac, Probe: mac, VersionProvider: mac, PostureSources: [mac], WatchedSetSources: []));
        return new(options, runtime);
    }

    private async Task StartServersAsync(IRouteSurveyGateway? routes = null)
    {
        // RootLayout adds the installation prefix. Both sides use that same private base directory.
        var files = new RootFilesystem(_layout.RootPrefix);
        files.EnsureDirectory(_layout.RunRootDaemonDir);
        _root = new(_layout, files, Engine, Clock, liveVerifyDuration: TimeSpan.Zero);
        var listener = new BoundedUdsServer(_layout.DaemonSocketPath, IpcSocketKind.RootDaemon,
            new MacPeerAuthenticator(ControlPeerAuthenticator.GetEffectiveUid()), _root.HandleRequestAsync,
            sandboxRoot: _layout.RootPrefix);
        _server = listener.RunAsync(_stop.Token);
        if (_server.IsCompleted) await _server;

        using var certificates = ScopedRootCaGenerator.Generate(Clock);
        _leaf = certificates.LeafCertificate.CopyWithPrivateKey(certificates.LeafKey);
        Host = CreateHost(routes);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = await Host.StartAsync(timeout.Token);
        Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Code.ToString() : null);
        var pin = _leaf.RawData;
        Client = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert is not null && cert.RawData.AsSpan().SequenceEqual(pin),
        })
        {
            BaseAddress = new Uri($"https://127.0.0.1:{Host.BoundHttpsPort}"),
            Timeout = TimeSpan.FromSeconds(10),
        };
    }

    public async Task<IssuedAccessTokenDto> IssueAsync(AccessPermission permission, string? label = null) =>
        await ControlAsync<IssuedAccessTokenDto>(IpcCommandKind.AccessTokenIssue,
            HttpProjection.Json(new IssueTokenRequest(label ?? $"test-{permission}", permission)));

    public async Task<T> ControlAsync<T>(IpcCommandKind command, string? payload = null)
    {
        const IpcSocketKind kind = IpcSocketKind.DaemonControl;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await socket.ConnectAsync(new UnixDomainSocketEndPoint(Host.ControlSocketPath), deadline.Token);
        using var stream = new NetworkStream(socket);
        var request = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, command, Guid.NewGuid().ToString("N"), payload);
        await stream.WriteAsync(IpcFraming.EncodeRequest(request, kind).Value, deadline.Token);
        var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
        await stream.ReadExactlyAsync(header, deadline.Token);
        var bytes = new byte[IpcFraming.ReadPayloadLength(header, kind).Value];
        await stream.ReadExactlyAsync(bytes, deadline.Token);
        var reply = IpcFraming.DecodeResponsePayload(bytes, kind).Value;
        Assert.Equal(request.RequestId, reply.RequestId);
        Assert.True(reply.Ok, reply.Error?.Code.ToString());
        return JsonSerializer.Deserialize(reply.PayloadJson!, DaemonHttpJsonContext.For<T>())!;
    }

    public Task<HttpResponseMessage> SendRawAsync(HttpRequestMessage request) => Client.SendAsync(request);

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path,
        IssuedAccessTokenDto? bearer = null, object? body = null, string? cookie = null, string? csrf = null,
        string? host = null, string? origin = null, string? lastEventId = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (bearer is not null) request.Headers.Authorization = new("Bearer", bearer.PlaintextSecret);
        if (cookie is not null) request.Headers.Add("Cookie", cookie);
        if (csrf is not null) request.Headers.Add("X-SwitchBoard-Csrf", csrf);
        if (host is not null) request.Headers.Host = host;
        if (origin is not null) request.Headers.Add("Origin", origin);
        if (lastEventId is not null) request.Headers.Add("Last-Event-ID", lastEventId);
        return await Client.SendAsync(request, path == "/v1/events/stream"
            ? HttpCompletionOption.ResponseHeadersRead : HttpCompletionOption.ResponseContentRead);
    }

    public async Task<JsonElement> JsonAsync(HttpMethod method, string path, IssuedAccessTokenDto? bearer = null,
        object? body = null, HttpStatusCode expected = HttpStatusCode.OK, string? cookie = null, string? csrf = null)
    {
        using var response = await SendAsync(method, path, bearer, body, cookie, csrf);
        if (response.StatusCode != expected)
        {
            var bodyText = await response.Content.ReadAsStringAsync();
            Assert.Fail($"Expected HTTP {(int)expected} ({expected}) for {method} {path}, got {(int)response.StatusCode} ({response.StatusCode}): {bodyText}");
        }
        return expected == HttpStatusCode.NoContent ? default : await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    public async Task ConfigureAsync(IssuedAccessTokenDto admin)
    {
        var operation = await JsonAsync(HttpMethod.Put, "/v1/network/config", admin, Candidate(), HttpStatusCode.Accepted);
        Assert.Equal("Pending", operation.GetProperty("outcome").GetString());
        var settled = await WaitForOperationAsync(operation.GetProperty("operationId").GetGuid(), admin);
        Assert.Equal("Committed", settled.GetProperty("outcome").GetString());
    }

    public async Task<JsonElement> WaitForOperationAsync(Guid operationId, IssuedAccessTokenDto admin, TimeSpan? timeout = null)
    {
        var limit = timeout ?? TimeSpan.FromSeconds(10);
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            var current = await JsonAsync(HttpMethod.Get, $"/v1/network/config/operations/{operationId:D}", admin);
            if (current.GetProperty("outcome").GetString() != "Pending")
            {
                return current;
            }

            if (elapsed.Elapsed >= limit)
            {
                Assert.Fail($"Operation {operationId:D} remained Pending after {limit.TotalSeconds:0.#}s: {current.GetRawText()}");
            }

            await Task.Delay(25);
        }
    }

    public object Candidate(string key = "first", long revision = 0, string summary = "Set up routing") =>
        new { clientRequestKey = key, expectedActiveRevision = revision, summary, canonicalSnapshotJson = Snapshot() };

    public string Snapshot(RoutingMode mode = RoutingMode.Rule, RuleKind second = RuleKind.Domain)
    {
        ExitSpec Exit(string name, string host) => ExitSpec.Create(EntityId.NewGuidV7(Clock), ProxyName.Create(name).Value,
            ExitProtocol.Socks5, HostEndpoint.Create(host).Value, ListenPort.Create(1080).Value, false, true,
            Socks5ExitOptions.Create(tls: true, udp: false).Value).Value;
        var tokyo = Exit("Tokyo 01", "tokyo.example.test");
        var singapore = Exit("Singapore 01", "singapore.example.test");
        var group = ProxyGroupSpec.Create(EntityId.NewGuidV7(Clock), GroupName.Create("Work").Value,
            ProxyGroupKind.Select, [tokyo.Name, singapore.Name], []).Value;
        var basic = BasicEngineSettings.Create(ProxyPort.Default, null, null, false, BindHost.Loopback, null,
            mode, false, EngineLogLevel.Info, true, false, 30, false,
            mode == RoutingMode.Global ? group.Name.ToProxyName() : null).Value;
        var match = second switch { RuleKind.ProcessName => "git", RuleKind.GeoIp => "US", _ => "other.example.test" };
        var config = NetworkConfiguration.Create(TrafficSettings.CreateDefault(), basic, EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(), DnsSettings.CreateDefault(), SnifferSettings.CreateDefault(),
            [tokyo, singapore], [], [], [group],
            [
                LeafRoutingRule.Create(RuleKind.Domain, "git.example.com", group.Name.ToProxyName()).Value,
                LeafRoutingRule.Create(second, match, tokyo.Name).Value,
                LeafRoutingRule.Create(RuleKind.DomainSuffix, "example.com", singapore.Name).Value,
                LeafRoutingRule.CreateMatch(ProxyName.Direct).Value,
            ], Clock).Value;
        return CanonicalConfigJsonCodec.Serialize(config);
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            Client?.Dispose();
            if (Host is not null) await Host.DisposeAsync();
        }
        finally
        {
            _leaf?.Dispose();
            _stop.Cancel();
            try { await _server.WaitAsync(TimeSpan.FromSeconds(5)); }
            finally
            {
                _stop.Dispose();
                try
                {
                    if (_root is not null) await _root.DisposeAsync();
                }
                finally
                {
                    if (Directory.Exists(_layout.RootPrefix)) Directory.Delete(_layout.RootPrefix, recursive: true);
                }
            }
        }
    }

    private sealed class TestMac(TimeProvider clock) : IRouteSurveyGateway, IPrimaryInterfaceObserver,
        IDirectPathProbe, IRunningMacOsVersionProvider, IProtectionSource
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
        public string Name => "Fixture";
        public string Source => Name;
        public Protection Protection => Protection.Administrators;
        public VerifiedVersions VerifiedOn => VerifiedVersions.Of("27", "27");

        public ValueTask<PostureReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken) =>
            ValueTask.FromResult(PostureReading.OfMembers(Protection, [AccountName.Create("fixture-admin").Value],
                Source, atUtc, "Member fixture-admin"));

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
}
