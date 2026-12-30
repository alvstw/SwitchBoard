using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.Anchors;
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
using static System.Net.Http.HttpMethod;
using static System.Net.HttpStatusCode;

namespace SwitchBoard.Cli.Tests;

public sealed class FullStackE2EIntegrationTests
{
    private const string Auth = "/v1/platform/auth";
    private const string Tampering = "/v1/machine/tampering";
    private const string LeakAudit = "/v1/network/leak-audit";

    [Fact]
    public Task BrowserSessionServesTheDashboardAndTracesThePrivateCliImportUntilLogout() => WithStackAsync(async app =>
    {
        await app.LoginAsync();
        await CheckDashboardAsync(app);
        var password = $"synthetic-{Guid.NewGuid():N}";
        var uuid = Guid.NewGuid().ToString("D");
        var file = app.Layout.RootPrefix + "/synthetic.yaml";
        File.WriteAllText(file, $"""
            mode: rule
            proxies:
              - name: East
                type: ss
                server: east.example.test
                port: 8388
                cipher: aes-256-gcm
                password: {password}
              - name: West
                type: vless
                server: west.example.test
                port: 443
                uuid: {uuid}
                tls: true
            proxy-groups:
              - name: Work
                type: select
                proxies: [East, West]
            rules:
              - DOMAIN,git.example.test,Work
              - MATCH,DIRECT
            """);

        var result = await app.CliAsync("network", "config", "import", file, "--apply", "--json");
        CheckRedaction(result.Output);
        CheckRedaction(result.Error);
        var applied = result.Json();
        Assert.Equal("Committed", applied.GetProperty("outcome").GetString());
        Assert.Equal(1, applied.GetProperty("activeRevision").GetInt64());
        var compiled = File.ReadAllText(app.Layout.RevisionConfigPath(1));
        Assert.True(compiled.Contains($"password: \"{password}\"", StringComparison.Ordinal));
        Assert.True(compiled.Contains($"uuid: \"{uuid}\"", StringComparison.Ordinal));

        var map = await app.JsonAsync(Get, "/v1/network/routing/map");
        CheckRedaction(map.GetRawText());
        Assert.Equal(1, map.GetProperty("activeRevision").GetInt64());
        var group = Assert.Single(map.GetProperty("groups").EnumerateArray());
        Assert.Equal("Work", group.GetProperty("label").GetString());
        var rules = map.GetProperty("rules");
        Assert.Equal(2, rules.GetArrayLength());
        Assert.Equal("git.example.test", rules[0].GetProperty("matchValue").GetString());
        Assert.Equal(group.GetProperty("id").GetString(), rules[0].GetProperty("targetRef").GetString());
        Assert.Equal("DIRECT", rules[1].GetProperty("targetRef").GetString());
        var destinations = map.GetProperty("destinations").EnumerateArray().ToDictionary(d => d.GetProperty("id").GetString()!);
        var members = group.GetProperty("memberRefs").EnumerateArray().Select(id => destinations[id.GetString()!]).ToArray();
        Assert.Equal(["East", "West"], members.Select(member => member.GetProperty("label").GetString()));
        Assert.All(members, member => Assert.True(member.GetProperty("hasSecret").GetBoolean()));
        Assert.Equal("Observed", group.GetProperty("selectionSource").GetString());
        Assert.Equal(members[0].GetProperty("id").GetString(), group.GetProperty("selectedRef").GetString());

        var config = await app.JsonAsync(Get, "/v1/network/config");
        CheckRedaction(config.GetRawText());
        var snapshot = config.GetProperty("canonicalSnapshotJson").GetString();
        Assert.False(string.IsNullOrEmpty(snapshot));
        const string input = "draft.example.test";
        var trace = await app.JsonAsync(Post, "/v1/network/routing/trace", body: new
        {
            input,
            draftCanonicalSnapshotJson = snapshot.Replace("git.example.test", input, StringComparison.Ordinal),
        });
        Assert.Equal("Matched", trace.GetProperty("outcome").GetString());
        Assert.Equal(0, trace.GetProperty("winningRuleIndex").GetInt32());
        Assert.Equal("Work", Assert.Single(trace.GetProperty("groupChain").EnumerateArray()).GetString());
        Assert.Empty(trace.GetProperty("missingEvidence").EnumerateArray());
        Assert.Empty(trace.GetProperty("unsupportedPredicates").EnumerateArray());
        var active = await app.JsonAsync(Post, "/v1/network/routing/trace", body: new { input });
        Assert.Equal(1, active.GetProperty("sourceRevision").GetInt64());
        Assert.Equal("DIRECT", active.GetProperty("resolvedDestination").GetString());

        await app.JsonAsync(Post, LeakAudit, Forbidden, includeCsrf: false);
        var audit = await app.JsonAsync(Post, LeakAudit);
        Assert.Equal(JsonValueKind.Array, audit.GetProperty("findings").ValueKind);
        await app.JsonAsync(Post, Auth + "/logout", NoContent);
        // Deliberately replay the original cookie to prove server-side invalidation.
        await app.JsonAsync(Get, Auth + "/me", Unauthorized);

        void CheckRedaction(string text)
        {
            Assert.False(text.Contains(password, StringComparison.Ordinal));
            Assert.False(text.Contains(uuid, StringComparison.Ordinal));
        }
    });

    [Fact]
    public Task ObserverCanReadOnlySummariesAndBrowserRevocationImmediatelyInvalidatesTheToken() => WithStackAsync(async app =>
    {
        var issued = await app.CliAsync("platform", "token", "issue", "observer-e2e", "--permission", "observe");
        var lines = issued.Success().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.True(Guid.TryParseExact(lines[0].Split(' ')[0], "D", out var id));
        var token = lines[1];
        var status = await app.JsonAsync(Get, "/v1/network/status", bearer: token);
        Assert.True(status.GetProperty("supervisorReachable").GetBoolean());
        await app.JsonAsync(Post, "/v1/network/engine/start", Forbidden, bearer: token);
        var audit = await app.JsonAsync(Get, "/v1/platform/audit", bearer: token);
        Assert.False(audit.TryGetProperty("tipDigestHex", out _));
        var entries = audit.GetProperty("entries").EnumerateArray();
        Assert.Contains(entries, entry => entry.GetProperty("actionKind").GetString() == "AccessTokenIssued");
        Assert.All(entries, entry => Assert.Equal(["actionKind", "occurredAtUtc", "sequence", "succeeded", "targetCategory"],
            entry.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal)));

        await app.LoginAsync();
        await app.JsonAsync(Delete, $"/v1/platform/tokens/{id:D}");
        await app.JsonAsync(Get, "/v1/network/status", Unauthorized, bearer: token);
        var tip = new AuditTipAnchorStore(app.Layout, new(app.Layout.RootPrefix)).Read();
        Assert.NotNull(tip);
        Assert.True(tip.Sequence > audit.GetProperty("tipSequence").GetInt64());
        var verified = (await app.CliAsync("platform", "audit", "verify", "--json")).Json();
        Assert.True(verified.GetProperty("chainValid").GetBoolean());
        Assert.True(verified.GetProperty("anchorAvailable").GetBoolean());
        Assert.True(verified.GetProperty("anchorMatched").GetBoolean());
        Assert.Equal(tip.Sequence, verified.GetProperty("verifiedEntryCount").GetInt64());
        Assert.Equal(tip.TipSha256Hex, verified.GetProperty("tipDigestHex").GetString());
    });

    [Fact]
    public Task LocalApprovalPinsTheSeenInventoryAndRefusesItsDigestAfterDrift() => WithStackAsync(async app =>
    {
        await app.LoginAsync();
        var first = await app.JsonAsync(Get, Tampering);
        Assert.Equal("NotApproved", LaunchItems(first).GetProperty("state").GetString());
        var seen = first.GetProperty("observedInventoryDigest").GetString();
        Assert.Matches("^[0-9a-f]{64}$", seen);
        var members = await app.JsonAsync(Get, Tampering + "/sets/LaunchItems/members");
        Assert.Equal(seen, members.GetProperty("observedInventoryDigest").GetString());
        Assert.True(members.GetProperty("streamWatermark").GetProperty("sequence").GetInt64() >= 0);
        var member = Assert.Single(members.GetProperty("members").EnumerateArray());
        Assert.Equal("com.example.fixture", member.GetProperty("identity").GetString());
        Assert.Matches("^[0-9a-f]{64}$", member.GetProperty("fingerprint").GetString());
        // SECURITY INVARIANT: INV-ROOT-ANCHORS. Even an administrator must use the two local sockets.
        await app.JsonAsync(Post, Tampering + "/approve", NotFound);
        Assert.False(File.Exists(app.Layout.BaselineDigestPath));
        var approval = (await app.CliAsync("machine", "tampering", "approve", "--seen-digest", seen!, "--json")).Json();
        var pin = approval.GetProperty("computedAnchorDigest").GetString();
        var approved = await app.JsonAsync(Get, Tampering);
        Assert.Equal("Matched", approved.GetProperty("anchorStatus").GetString());
        Assert.Equal(pin, approved.GetProperty("rootPinnedDigest").GetString());
        Assert.Equal("AsApproved", LaunchItems(approved).GetProperty("state").GetString());

        app.Mac.Changed = true;
        var drift = await app.JsonAsync(Post, Tampering + "/scan");
        Assert.NotEqual(seen, drift.GetProperty("observedInventoryDigest").GetString());
        await app.JsonAsync(Get, $"{Tampering}/sets/LaunchItems/members?cursor={seen}:0", Conflict);
        var set = LaunchItems(drift);
        Assert.Equal("Changed", set.GetProperty("state").GetString());
        var change = Assert.Single(set.GetProperty("changes").EnumerateArray());
        Assert.Equal("Changed", change.GetProperty("kind").GetString());
        Assert.Equal("com.example.fixture", change.GetProperty("identity").GetString());
        var refused = await app.CliAsync("machine", "tampering", "approve", "--seen-digest", seen!);
        Assert.Equal(1, refused.ExitCode);
        Assert.Contains("InventoryNotAsSeen", refused.Error);
        var after = await app.JsonAsync(Post, Tampering + "/scan");
        Assert.Equal(pin, after.GetProperty("rootPinnedDigest").GetString());
        Assert.Equal("Changed", LaunchItems(after).GetProperty("state").GetString());

        static JsonElement LaunchItems(JsonElement status) =>
            status.GetProperty("sets").EnumerateArray().Single(set => set.GetProperty("set").GetString() == "LaunchItems");
    });

    [Fact]
    public async Task EmergencyGuidanceLeadsToWorkingRootCommandsWhileTheDaemonIsDown()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        Assert.True((await sandbox.RunAsync("status", "--json")).Json().GetProperty("supervisorReachable").GetBoolean());
        await sandbox.StopDaemonAsync();
        var offline = await sandbox.RunAsync("status");
        Assert.NotEqual(0, offline.ExitCode);
        Assert.Contains("switchboard unseal", offline.Error);
        var status = (await sandbox.RunAsync("root", "status")).Json();
        Assert.Equal(0, status.GetProperty("activeRevision").GetInt64());
        var before = sandbox.Restores;
        Assert.Equal("OK\n", (await sandbox.RunAsync("unseal")).Success());
        Assert.Equal(before + 1, sandbox.Restores);
    }

    private static async Task CheckDashboardAsync(Site app)
    {
        var index = File.ReadAllBytes(Path.Combine(app.Dashboard, "index.html"));
        Assert.NotEmpty(index);
        foreach (var path in new[] { "/", "/engine", "/routing", "/recovery", "/security", "/audit", "/settings" })
        {
            using var response = await app.Client.GetAsync(path);
            Assert.Equal(OK, response.StatusCode);
            Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal("no-store", Assert.Single(response.Headers.GetValues("Cache-Control")));
            Assert.Equal("default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
                Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
            Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
            Assert.Equal(index, await response.Content.ReadAsByteArrayAsync());
        }
        foreach (var extension in new[] { "js", "css", "woff2" })
        {
            var assets = Directory.GetFiles(Path.Combine(app.Dashboard, "assets"), "*." + extension);
            Assert.NotEmpty(assets);
            foreach (var file in assets)
            {
                var bytes = await app.Client.GetByteArrayAsync("/assets/" + Path.GetFileName(file));
                Assert.True(bytes.AsSpan().SequenceEqual(File.ReadAllBytes(file)));
            }
        }

        // Send the literal dot segment. Default Uri normalization would silently request /tls/leaf/leaf.key.
        var target = new Uri(app.Client.BaseAddress + "../tls/leaf/leaf.key",
            new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using var denied = await app.Client.GetAsync(target);
        Assert.Equal(NotFound, denied.StatusCode);
        Assert.Equal("application/json", denied.Content.Headers.ContentType?.MediaType);
        Assert.Equal("NotFound", (await denied.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString());
    }

    private static string DashboardDirectory(string root)
    {
        var repo = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(repo.FullName, "SwitchBoard.slnx")))
            repo = repo.Parent ?? throw new DirectoryNotFoundException("Cannot find SwitchBoard.slnx.");
        var dist = Path.Combine(repo.FullName, "dashboard", "dist");
        if (File.Exists(Path.Combine(dist, "index.html"))) return dist;

        var fallback = root + "/dashboard";
        Directory.CreateDirectory(fallback + "/assets");
        File.WriteAllText(fallback + "/index.html", """
            <!doctype html><title>SwitchBoard</title><link rel="stylesheet" href="/assets/style.css">
            <div id="root"></div><script type="module" src="/assets/app.js"></script>
            """);
        File.WriteAllText(fallback + "/assets/app.js", "document.getElementById('root').textContent = 'SwitchBoard';");
        File.WriteAllText(fallback + "/assets/style.css", "@font-face{font-family:fixture;src:url('/assets/font.woff2')}");
        File.WriteAllBytes(fallback + "/assets/font.woff2", "wOF2-fixture"u8.ToArray());
        return fallback;
    }

    // Installer lays out both socket parents and the TLS pair consumed by the real daemon.
    private static async Task WithStackAsync(Func<Site, Task> journey)
    {
        var root = "/private/tmp/sb-e2e-" + Guid.NewGuid().ToString("N")[..8];
        Directory.CreateDirectory(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            var clock = new TestClock();
            var installed = new InstallerOrchestrator(new SandboxSystem(root), clock).Install(new());
            Assert.True(installed.IsSuccess, installed.IsFailure ? installed.Error.Message : null);
            var layout = new RootLayout(root);
            await using var supervisor = new RootSupervisorCoordinator(layout, new RootFilesystem(root),
                new SyntheticEngine(), clock, liveVerifyDuration: TimeSpan.Zero);
            using var stop = new CancellationTokenSource();
            var peers = new SandboxPeer();
            var daemonSocket = Listen(layout.DaemonSocketPath, IpcSocketKind.RootDaemon);
            var localSocket = Listen(layout.LocalSocketPath, IpcSocketKind.RootLocal);
            try
            {
                if (daemonSocket.IsCompleted) await daemonSocket;
                if (localSocket.IsCompleted) await localSocket;
                var dashboard = DashboardDirectory(root);
                var options = new DaemonOptions
                {
                    SandboxRoot = root,
                    Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(root, clock),
                    HttpsPort = 0,
                    DashboardRootPath = dashboard,
                };
                var mac = new TestMac(clock);
                var runtime = SwitchBoardRuntime.CreateForTesting(options.Runtime, new(
                    Routes: mac, Interfaces: mac, Probe: mac, VersionProvider: mac, PostureSources: [], WatchedSetSources: [mac]));
                await using var daemon = new SwitchBoardDaemonHost(options, runtime);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var started = await daemon.StartAsync(timeout.Token);
                Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Message : null);
                using var leaf = X509Certificate2.CreateFromPem(File.ReadAllText(options.LeafCertificatePath));
                var pin = leaf.RawData;
                using var client = new HttpClient(new HttpClientHandler
                {
                    UseProxy = false,
                    UseCookies = false,
                    AllowAutoRedirect = false,
                    ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
                        certificate is not null && certificate.RawData.AsSpan().SequenceEqual(pin),
                })
                {
                    BaseAddress = new Uri($"https://127.0.0.1:{daemon.BoundHttpsPort}/"),
                    Timeout = TimeSpan.FromSeconds(10),
                };
                await journey(new Site(layout, dashboard, mac, client, clock));
            }
            finally
            {
                stop.Cancel();
                await Task.WhenAll(daemonSocket, localSocket).WaitAsync(TimeSpan.FromSeconds(5));
            }

            Task Listen(string path, IpcSocketKind kind) =>
                new BoundedUdsServer(path, kind, peers, supervisor.HandleRequestAsync, sandboxRoot: root).RunAsync(stop.Token);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    private sealed class Site(RootLayout layout, string dashboard, TestMac mac, HttpClient client, TestClock clock)
    {
        private string? _csrf;
        private string? _cookie;
        public RootLayout Layout => layout;
        public TestMac Mac => mac;
        public string Dashboard => dashboard;
        public HttpClient Client => client;

        public Task<CliResult> CliAsync(params string[] args) =>
            CliResult.RunAsync(new SwitchBoardCliApp(clock: clock), [.. args, "--sandbox-root", layout.RootPrefix]);

        public async Task LoginAsync()
        {
            var port = client.BaseAddress!.Port.ToString(CultureInfo.InvariantCulture);
            var output = (await CliAsync("ui", "--no-open", "--port", port)).Success().TrimEnd();
            var prefix = $"https://switchboard.localhost:{port}/#nonce=";
            Assert.True(output.StartsWith(prefix, StringComparison.Ordinal) && output.Length > prefix.Length);
            using var login = await client.PostAsJsonAsync(Auth + "/exchange", new { nonce = output[prefix.Length..] });
            Assert.Equal(OK, login.StatusCode);
            var parts = login.Headers.GetValues("Set-Cookie").Single().Split(';', StringSplitOptions.TrimEntries);
            _cookie = parts[0];
            const string cookieName = "__Host-sb_session=";
            Assert.True(_cookie.StartsWith(cookieName, StringComparison.Ordinal) && _cookie.Length > cookieName.Length);
            foreach (var flag in new[] { "Secure", "HttpOnly", "SameSite=Strict", "Path=/" })
                Assert.Contains(flag, parts.Skip(1), StringComparer.OrdinalIgnoreCase);
            var identity = await login.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("BrowserSession", identity.GetProperty("authKind").GetString());
            Assert.Equal("Administer", identity.GetProperty("permission").GetString());
            Assert.Equal(42, identity.GetProperty("capabilities").GetArrayLength());
            _csrf = identity.GetProperty("csrfToken").GetString();
            Assert.False(string.IsNullOrEmpty(_csrf));
        }

        public async Task<JsonElement> JsonAsync(HttpMethod method, string path, HttpStatusCode expected = OK,
            object? body = null, string? bearer = null, bool includeCsrf = true)
        {
            using var request = new HttpRequestMessage(method, path);
            if (body is not null) request.Content = JsonContent.Create(body);
            if (bearer is not null) request.Headers.Authorization = new("Bearer", bearer);
            else
            {
                request.Headers.Add("Cookie", _cookie);
                if (includeCsrf && method != Get) request.Headers.Add("X-SwitchBoard-Csrf", _csrf);
            }
            using var response = await client.SendAsync(request);
            Assert.Equal(expected, response.StatusCode);
            return expected == NoContent ? default : await response.Content.ReadFromJsonAsync<JsonElement>();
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
        public bool Changed { get; set; }
        public string Name => "Fixture";
        public string Source => Name;
        public WatchedSet Set => WatchedSet.LaunchItems;
        public VerifiedVersions VerifiedOn => VerifiedVersions.Of("27", "27");

        public ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SetReading.Of(Set,
                [new(MemberIdentity.Create("com.example.fixture").Value, Fingerprint.Of(Changed ? "changed"u8 : "fixture"u8))],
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
        public ValueTask<Result<IReadOnlyList<ProxyGroupSnapshot>>> GetProxyGroupSnapshotsAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(Result.Success<IReadOnlyList<ProxyGroupSnapshot>>(
                [new("Work", "Selector", "East", ["East", "West"])]));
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
