using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.MacOS.Tampering;
using SwitchBoard.Network.Internal.Connectivity;
using static System.Net.Http.HttpMethod;
using static System.Net.HttpStatusCode;

namespace SwitchBoard.Daemon.Tests;

// The fork notification covers the whole test process.
[CollectionDefinition(nameof(Phase4StaticAndTamperingTests), DisableParallelization = true)]
public sealed class Phase4Collection;

[Collection(nameof(Phase4StaticAndTamperingTests))]
public sealed class Phase4StaticAndTamperingTests
{
    private static readonly WatchedSet[] ExpectedSets =
    [
        WatchedSet.LaunchItems, WatchedSet.SystemExtensions, WatchedSet.TrustedCertificates,
        WatchedSet.SystemProxy, WatchedSet.NameResolution, WatchedSet.Authorization,
        WatchedSet.Authentication, WatchedSet.ManagementProfiles,
    ];

    [Fact]
    public void NativeSourcesCoverEachWatchedSetExactlyOnce()
    {
        var sources = MacTamperingSources.CreateAllSources(new FixtureVersion());
        Assert.Equal(ExpectedSets, sources.Select(source => source.Set).Order());
    }

    [Fact]
    public void TamperingSourcesNeverStartPrograms()
    {
        // PRES-UNPRIV-NO-EXEC
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Join(root.FullName, "SwitchBoard.slnx")))
            root = root.Parent;
        Assert.NotNull(root);
        var folder = Path.Join(root.FullName, "src/modules/Machine/SwitchBoard.Machine.MacOS/Tampering");
        var files = Directory.GetFiles(folder, "*.cs", SearchOption.AllDirectories);
        Assert.Contains(Path.Join(folder, "MacTamperingSources.cs"), files);
        foreach (var file in files)
        {
            var source = File.ReadAllText(file);
            Assert.DoesNotContain("ProcessStartInfo", source, StringComparison.Ordinal);
            Assert.DoesNotMatch(@"\bProcess\s*\.\s*Start\b", source);
        }
    }

    [VerifiedMacFact]
    public async Task TwoUnprivilegedNativeScansReadAllEightSetsWithoutForking()
    {
        Assert.NotEqual(0u, ControlPeerAuthenticator.GetEffectiveUid());
        var version = new RunningMacOsVersionProvider();
        var scanner = new WatchedSetScanner(MacTamperingSources.CreateAllSources(version), version, TimeProvider.System);
        using var queue = ForkWatch.Start();
        var first = await ScanAsync(scanner);
        var second = await ScanAsync(scanner);
        ForkWatch.AssertNoFork(queue);

        foreach (var inventory in new[] { first, second })
        {
            Assert.Equal(MacOSVersion.Create("27.2.1").Value, inventory.RunningOn);
            Assert.Equal(ExpectedSets, inventory.Readings.Select(reading => reading.Set));
            foreach (var reading in inventory.Readings)
            {
                Assert.True(reading.IsRead, $"{reading.Set} was not read ({reading.NotReadBecause}).");
                Assert.True(reading.Verified);
                Assert.InRange(reading.Members.Count, 0, 4096);
            }
            Assert.True(Fingerprint.IsDigest(inventory.Digest.Value));
        }
        Assert.True(first.Digest == second.Digest, "Consecutive native inventories differed.");
    }

    private sealed class VerifiedMacFactAttribute : FactAttribute
    {
        public VerifiedMacFactAttribute()
        {
            if (Environment.OSVersion.Version is not { Major: 27, Minor: 2, Build: 1 })
                Skip = "The live eight-set scan requires macOS 27.2.1.";
        }
    }

    // Darwin sys/event.h. A queued NOTE_FORK also catches children that exit before the scan ends.
    private static class ForkWatch
    {
        private const string LibSystem = "/usr/lib/libSystem.B.dylib";
        private const short ProcessFilter = -5;
        private const ushort Add = 1;
        private const uint NoteFork = 0x40000000, Immediate = 1;

        [StructLayout(LayoutKind.Sequential, Size = 48)]
        private struct Event
        {
            internal ulong Ident;
            internal short Filter;
            internal ushort Flags;
            internal uint FilterFlags;
        }

        [DllImport(LibSystem, EntryPoint = "kqueue")]
        private static extern int OpenQueue();

        [DllImport(LibSystem, EntryPoint = "kevent64")]
        private static extern int Events(SafeFileHandle queue, in Event change, int changes,
            out Event result, int capacity, uint flags, nint timeout);

        internal static SafeFileHandle Start()
        {
            var queue = new SafeFileHandle(OpenQueue(), ownsHandle: true);
            try
            {
                Assert.False(queue.IsInvalid);
                var watch = new Event
                {
                    Ident = (ulong)Environment.ProcessId,
                    Filter = ProcessFilter,
                    Flags = Add,
                    FilterFlags = NoteFork,
                };
                Assert.Equal(0, Events(queue, watch, 1, out _, 0, Immediate, 0));
                return queue;
            }
            catch
            {
                queue.Dispose();
                throw;
            }
        }

        internal static void AssertNoFork(SafeFileHandle queue) =>
            Assert.Equal(0, Events(queue, default, 0, out _, 1, Immediate, 0));
    }

    private sealed class FixtureVersion : IRunningMacOsVersionProvider
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
    }

    private static Task<Inventory> ScanAsync(WatchedSetScanner scanner) =>
        scanner.ScanAsync(DateTimeOffset.UtcNow, MachineTamperingFsm.PerSourceDeadline, CancellationToken.None);

    [Theory]
    [InlineData(WatchedSet.Authentication, "pam.d/login", "pam.d/login", "auth required pam_deny.so\n")]
    [InlineData(WatchedSet.ManagementProfiles, "managed/test.plist", "managed/test.plist", "<plist><dict/></plist>")]
    public async Task WatchedFilesAreHashedAndLinksInvalidateTheWholeSet(
        WatchedSet set, string relativePath, string identity, string contents)
    {
        using var files = new TemporaryDirectory();
        var version = new FixtureVersion();
        WatchedSetSource source;
        if (set == WatchedSet.Authentication)
        {
            source = new AuthenticationSource(version, files.Folder("pam.d"), files.PathFor("sshd_config"),
                files.Folder("sshd_config.d"));
            files.Write("sshd_config", "PermitRootLogin no\n");
        }
        else
        {
            files.Folder("profiles/Settings");
            files.Write("profiles/.profilesAreInstalled", "1");
            source = new ManagementProfilesSource(version, files.PathFor("profiles"), files.Folder("managed"));
        }

        var scanner = new WatchedSetScanner([source], version, TimeProvider.System);
        var path = files.Write(relativePath, contents);
        async Task<Fingerprint> ReadDigestAsync()
        {
            var inventory = await ScanAsync(scanner);
            var reading = inventory.Of(set);
            Assert.True(reading.IsRead);
            Assert.Equal(2, reading.Members.Count);
            var member = Assert.Single(reading.Members, item => item.Identity.Value == identity);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData([0x00, .. File.ReadAllBytes(path)])), member.Fingerprint.Value);
            return inventory.Digest;
        }

        var before = await ReadDigestAsync();
        File.AppendAllText(path, "\n");
        Assert.NotEqual(before, await ReadDigestAsync());

        var outside = files.PathFor("outside");
        File.Move(path, outside);
        File.CreateSymbolicLink(path, outside);
        var refused = (await ScanAsync(scanner)).Of(set);
        Assert.Equal(NotReadReason.NotUnderstood, refused.NotReadBecause);
        Assert.Empty(refused.Members);
    }

    private const string Index = "<!doctype html><title>Fixture dashboard</title>";
    private const string Script = "export const app = true;";
    private const string Styles = "body { color: navy; }";
    private const string Outside = "outside fixture";
    private const string Immutable = "public, max-age=31536000, immutable";

    [Fact]
    public Task AnonymousDashboardReadsUseTheBundleAndSecurityHeaders() => WithDashboardAsync(async client =>
    {
        using var page = await client.GetAsync("/");
        await AssertAssetAsync(page, "text/html; charset=utf-8", "no-store", Index);
        string Header(string name) => Assert.Single(page.Headers.GetValues(name));
        Assert.Equal("default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            Header("Content-Security-Policy"));
        Assert.Equal("DENY", Header("X-Frame-Options"));
        Assert.Equal("nosniff", Header("X-Content-Type-Options"));
        Assert.Equal("no-referrer", Header("Referrer-Policy"));
        Assert.False(page.Headers.Contains("Access-Control-Allow-Origin"));

        using var head = new HttpRequestMessage(Head, "/");
        using var metadata = await client.SendAsync(head);
        Assert.Equal(OK, metadata.StatusCode);
        Assert.Equal(page.Content.Headers.ContentLength, metadata.Content.Headers.ContentLength);
        Assert.Empty(await metadata.Content.ReadAsByteArrayAsync());

        using var fallback = await client.GetAsync("/routing/exits");
        await AssertAssetAsync(fallback, "text/html; charset=utf-8", "no-store", Index);
        using var script = await client.GetAsync("/assets/app.hash123.js");
        await AssertAssetAsync(script, "text/javascript; charset=utf-8", Immutable, Script);
        using var styles = await client.GetAsync("/assets/app.hash123.css");
        await AssertAssetAsync(styles, "text/css; charset=utf-8", Immutable, Styles);
        using var icon = await client.GetAsync("/favicon.ico");
        await AssertAssetAsync(icon, "image/x-icon", "no-cache", "icon");
    });

    private static async Task AssertAssetAsync(HttpResponseMessage response, string type, string cache, string contents)
    {
        Assert.Equal(OK, response.StatusCode);
        Assert.Equal(type, response.Content.Headers.ContentType?.ToString());
        Assert.Equal(cache, Assert.Single(response.Headers.NonValidated["Cache-Control"]));
        Assert.Equal(contents, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public Task TraversalLinksAndMissingAssetsNeverServeAFileOrTheSpa() => WithDashboardAsync(async client =>
    {
        // INV-STATIC-CONTAINED. A normalized traversal would return this in-bundle decoy.
        using var decoy = await client.GetAsync("/outside.txt");
        await AssertAssetAsync(decoy, "text/plain; charset=utf-8", "no-cache", "decoy");
        foreach (var path in new[] { "/../outside.txt", "/%2e%2e/outside.txt", "/assets/escape.js",
            "/evil.sh", "/assets/missing.js", "/assets/missing", "/missing.js" })
        {
            var target = new Uri(client.BaseAddress + path[1..],
                new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
            Assert.Equal(path, target.PathAndQuery);
            using var response = await client.GetAsync(target);
            await AssertErrorAsync(response, NotFound);
        }
    });

    [Fact]
    public Task ApiRoutesNeverFallBackToTheDashboard() => WithDashboardAsync(async client =>
    {
        using var missing = await client.GetAsync("/v1/does-not-exist");
        await AssertErrorAsync(missing, NotFound);
        using var issue = await client.PostAsync("/v1/platform/tokens", null);
        await AssertErrorAsync(issue, NotFound);
        using var list = await client.GetAsync("/v1/platform/tokens");
        await AssertErrorAsync(list, Unauthorized);
    });

    private static async Task AssertErrorAsync(HttpResponseMessage response, HttpStatusCode expected)
    {
        Assert.Equal(expected, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(Index, body, StringComparison.Ordinal);
        Assert.DoesNotContain(Outside, body, StringComparison.Ordinal);
        Assert.Equal(expected.ToString(), JsonElement.Parse(body).GetProperty("code").GetString());
    }

    [Fact]
    public async Task MissingDashboardReturnsNotFound()
    {
        await using var app = await DaemonSandbox.StartAsync();
        using var response = await app.SendAsync(Get, "/");
        await AssertErrorAsync(response, NotFound);
    }

    [Fact]
    public void DashboardDirectoryRequiresASandboxAndAValidPath()
    {
        using var files = new TemporaryDirectory();
        var dashboard = files.Folder("bundle");
        var clock = new TestClock();
        var options = DaemonOptions.ParseArgs(["--sandbox-root", files.Root, "--dashboard-dir", dashboard], clock).Value;
        Assert.Equal(files.Root, options.SandboxRoot);
        Assert.Equal(dashboard, options.DashboardRootPath);
        Assert.IsType<InvalidValueError>(DaemonOptions.ParseArgs(["--dashboard-dir", dashboard], clock).Error);
        foreach (var invalid in new[] { "", " ", "/", "bad\0path", "--https-port", DaemonOptions.InstallationRoot })
        {
            var refused = DaemonOptions.ParseArgs(["--sandbox-root", files.Root, "--dashboard-dir", invalid], clock);
            Assert.IsType<InvalidValueError>(refused.Error);
        }
    }

    private static async Task WithDashboardAsync(Func<HttpClient, Task> check)
    {
        using var files = new TemporaryDirectory();
        var dashboard = files.Folder("bundle");
        files.Folder("bundle/assets");
        files.Write("bundle/index.html", Index);
        files.Write("bundle/assets/app.hash123.js", Script);
        files.Write("bundle/assets/app.hash123.css", Styles);
        files.Write("bundle/favicon.ico", "icon");
        files.Write("bundle/evil.sh", "exit 1");
        files.Write("bundle/outside.txt", "decoy");
        File.CreateSymbolicLink(files.PathFor("bundle/assets/escape.js"), files.Write("outside.txt", Outside));

        var clock = new TestClock();
        using var certificates = ScopedRootCaGenerator.Generate(clock);
        using var leaf = certificates.LeafCertificate.CopyWithPrivateKey(certificates.LeafKey);
        var options = DaemonOptions.ParseArgs(
            ["--sandbox-root", files.Root, "--dashboard-dir", dashboard, "--https-port", "0"], clock).Value
            with
        { OverrideCertificate = leaf };
        var runtime = SwitchBoardRuntime.CreateForTesting(options.Runtime, new(
            Routes: new EmptyRoutes(), VersionProvider: new FixtureVersion(), PostureSources: [], WatchedSetSources: []));
        await using var host = new SwitchBoardDaemonHost(options, runtime);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = await host.StartAsync(timeout.Token);
        Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Code.ToString() : null);
        var pin = leaf.RawData;
        using var client = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert is not null && cert.RawData.AsSpan().SequenceEqual(pin),
        })
        {
            BaseAddress = new Uri($"https://127.0.0.1:{host.BoundHttpsPort}/"),
            Timeout = TimeSpan.FromSeconds(10),
        };
        await check(client);
    }

    private sealed class EmptyRoutes : IRouteSurveyGateway
    {
        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(int maxRoutes, CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<RouteSurveySnapshot>>(new RouteSurveySnapshot(DateTimeOffset.UtcNow, null, false, []));
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        // Keep the physical path short enough for the daemon's Unix socket.
        public string Root { get; } = Directory.CreateDirectory($"/private/tmp/sb-phase4-{Guid.NewGuid().ToString("N")[..12]}",
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).FullName;
        public string PathFor(string name) => Path.Combine(Root, name);
        public string Folder(string name) => Directory.CreateDirectory(PathFor(name)).FullName;
        public string Write(string name, string value)
        {
            var path = PathFor(name);
            File.WriteAllText(path, value);
            return path;
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
