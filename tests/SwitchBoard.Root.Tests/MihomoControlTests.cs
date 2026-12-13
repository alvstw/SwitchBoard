using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.MacOS.Network;

namespace SwitchBoard.Root.Tests;

public sealed class MihomoControlTests : IDisposable
{
    private const string Version = """{"version":"v1.19.35","meta":true}""";
    private const string Diagnostic = "synthetic-private-diagnostic";
    private const string Probe = "https://example.invalid/check?a=1&b=2";
    private const string Listing = """
        {"proxies":{
          "Choice":{"type":"Selector","now":"Automatic","all":["Automatic","West"]},
          "Automatic":{"type":"URLTest","now":"West","all":["East","West"]},
          "West":{"type":"Trojan"},
          "East":{"type":"Shadowsocks"},
          "DIRECT":{"type":"Direct"}
        }}
        """;

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("sb-mc-");
    private string FilePath(string name) => Path.Combine(_directory.FullName, name);
    private string ActivePath => FilePath("active.yaml");
    private string SocketPath => FilePath("m.sock");
    public void Dispose() => _directory.Delete(recursive: true);

    [Fact]
    public async Task VersionUsesHttp11OverTheControllerSocket()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync(Version);
        var version = await server.Client.GetVersionAsync();
        Assert.Equal(new Request("GET /version HTTP/1.1", ""), await request);
        Assert.Equal("v1.19.35", version.Value);
    }

    [Theory]
    [InlineData(16384, true)]
    [InlineData(16385, false)]
    public async Task VersionResponseIsBoundedEvenWhenTheJsonIsValid(int bytes, bool accepted)
    {
        using var server = new Controller(SocketPath, ActivePath);
        // Make the client measure the body instead of rejecting a declared length.
        var request = server.ReplyAsync(Version.PadRight(bytes), omitLength: true);
        var version = await server.Client.GetVersionAsync();
        await request;
        if (accepted)
        {
            Assert.Equal("v1.19.35", version.Value);
        }
        else
        {
            Assert.IsType<UnavailableError>(version.Error);
        }
    }

    [Fact]
    public async Task ServerErrorDoesNotExposeResponseText()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync(Diagnostic, 500);
        var version = await server.Client.GetVersionAsync();
        await request;
        Assert.IsType<UnavailableError>(version.Error);
        Assert.DoesNotContain(Diagnostic, version.Error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ListingsAndSnapshotsRetainMembersAndSelectionsButExcludeIndividualExits()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var listing = server.ReplyAsync(Listing);
        var groups = await server.Client.ListProxyGroupsAsync();
        Assert.Equal("GET /proxies HTTP/1.1", (await listing).Line);
        Assert.Equal(2, groups.Value.Count);
        Assert.Equal(["Automatic", "West"], groups.Value["Choice"]);
        Assert.Equal(["East", "West"], groups.Value["Automatic"]);

        var snapshot = server.ReplyAsync(Listing);
        var snapshots = await server.Client.GetProxyGroupSnapshotsAsync();
        Assert.Equal("GET /proxies HTTP/1.1", (await snapshot).Line);
        var byName = snapshots.Value.ToDictionary(group => group.Name);
        Assert.Equal(2, byName.Count);
        Assert.Equal("Selector", byName["Choice"].Type);
        Assert.Equal("Automatic", byName["Choice"].SelectedNow);
        Assert.Equal("URLTest", byName["Automatic"].Type);
        Assert.Equal("West", byName["Automatic"].SelectedNow);
        Assert.Equal(["Automatic", "West"], byName["Choice"].Members);
        Assert.Equal(["East", "West"], byName["Automatic"].Members);
    }

    [Fact]
    public async Task SelectionEscapesOnePathSegmentAndSendsOnlyTheChosenName()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync("", 204);
        var result = await server.Client.SelectProxyAsync("West ?A+B", "West");
        Assert.Equal(new Request("PUT /proxies/West%20%3FA%2BB HTTP/1.1", """{"name":"West"}"""), await request);
        Assert.True(result.IsSuccess);
    }

    [Fact]
    public async Task MissingSelectionMapsToNotFoundWithoutResponseText()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync(Diagnostic, 404);
        var result = await server.Client.SelectProxyAsync("Choice", "Gone");
        await request;
        Assert.IsType<NotFoundError>(result.Error);
        Assert.DoesNotContain(Diagnostic, result.Error.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("../configs")]
    [InlineData("a/b")]
    [InlineData("")]
    [InlineData(".")]
    [InlineData(@"a\b")]
    public async Task UnsafeNamesCannotReachSelectionOrDelayEndpoints(string name)
    {
        using var server = new Controller(SocketPath, ActivePath);
        Assert.IsType<InvalidValueError>((await server.Client.SelectProxyAsync(name, "West")).Error);
        Assert.IsType<InvalidValueError>((await server.Client.SelectProxyAsync("Choice", name)).Error);
        Assert.IsType<InvalidValueError>((await server.Client.TestSingleExitDelayAsync(name, Probe, TimeSpan.FromSeconds(2))).Error);
        server.AssertNoConnection();
    }

    [Theory]
    [InlineData(500)]
    [InlineData(10000)]
    public async Task DelayChecksExitFirstAndEscapesTheProbeUrl(int milliseconds)
    {
        using var server = new Controller(SocketPath, ActivePath);
        var lookup = server.ReplyAsync(Listing);
        var pending = server.Client.TestSingleExitDelayAsync("West", Probe, TimeSpan.FromMilliseconds(milliseconds));
        Assert.Equal("GET /proxies HTTP/1.1", (await lookup).Line);
        var request = server.ReplyAsync("""{"delay":73,"message":"ignored"}""");
        var result = await pending;
        Assert.Equal($"GET /proxies/West/delay?timeout={milliseconds}&url=https%3A%2F%2Fexample.invalid%2Fcheck%3Fa%3D1%26b%3D2 HTTP/1.1",
            (await request).Line);
        Assert.Equal(73, result.Value);
    }

    [Theory]
    [InlineData("Choice")]
    [InlineData("Automatic")]
    [InlineData("DIRECT")]
    [InlineData("Unknown")]
    public async Task DelayCannotTargetAGroupDirectConnectionOrUnknownExit(string target)
    {
        using var server = new Controller(SocketPath, ActivePath);
        var lookup = server.ReplyAsync(Listing);
        var result = await server.Client.TestSingleExitDelayAsync(target, Probe, TimeSpan.FromSeconds(2));
        Assert.Equal("GET /proxies HTTP/1.1", (await lookup).Line);
        Assert.Equal(target == "Unknown" ? ErrorCode.NotFound : ErrorCode.InvalidValue, result.Error.Code);
        server.AssertNoConnection();
    }

    [Theory]
    [InlineData(Probe, 499)]
    [InlineData(Probe, 10001)]
    [InlineData("file:///example.invalid", 1000)]
    [InlineData("ftp://example.invalid", 1000)]
    [InlineData("http://localhost/check", 1000)]
    [InlineData("https://127.0.0.1/check", 1000)]
    [InlineData("http://[::1]/check", 1000)]
    [InlineData("https://", 1000)]
    [InlineData("not a url", 1000)]
    public async Task InvalidDelayInputsAreRefusedBeforeAnyControllerRequest(string url, int milliseconds)
    {
        using var server = new Controller(SocketPath, ActivePath);
        var result = await server.Client.TestSingleExitDelayAsync("West", url, TimeSpan.FromMilliseconds(milliseconds));
        server.AssertNoConnection();
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public async Task ReloadSendsOnlyTheExactActiveConfigPath()
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync("", 204);
        var result = await server.Client.HotReloadActiveConfigAsync(ActivePath);
        var received = await request;
        Assert.Equal("PUT /configs?force=true HTTP/1.1", received.Line);
        using var body = JsonDocument.Parse(received.Body);
        Assert.Equal("path", Assert.Single(body.RootElement.EnumerateObject()).Name);
        Assert.Equal(ActivePath, body.RootElement.GetProperty("path").GetString());
        Assert.True(result.IsSuccess);
    }

    [Theory]
    [InlineData(false, "other.yaml")]
    [InlineData(false, "active.yaml")]
    [InlineData(true, "active.yaml")]
    public async Task ReloadRejectsMismatchedOrRelativePathsBeforeConnecting(bool relativeActive, string name)
    {
        using var server = new Controller(SocketPath, relativeActive ? name : ActivePath);
        var expected = name == "other.yaml" ? FilePath(name) : name;
        var result = await server.Client.HotReloadActiveConfigAsync(expected);
        server.AssertNoConnection();
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [Fact]
    public async Task TunnelDeviceReadsOnlyTunEnableAndDeviceOverControllerSocket()
    {
        using var server = new Controller(SocketPath, ActivePath);

        var enabledRequest = server.ReplyAsync("""{"port":7890,"tun":{"enable":true,"device":"utun7","stack":"system"}}""");
        var enabled = await server.Client.GetTunnelDeviceAsync();
        Assert.Equal(new Request("GET /configs HTTP/1.1", ""), await enabledRequest);
        Assert.Equal("utun7", enabled.Value);

        var disabledRequest = server.ReplyAsync("""{"tun":{"enable":false,"device":"utun7"}}""");
        var disabled = await server.Client.GetTunnelDeviceAsync();
        Assert.Equal("GET /configs HTTP/1.1", (await disabledRequest).Line);
        Assert.Null(disabled.Value);

        var absentRequest = server.ReplyAsync("""{"port":7890}""");
        var absent = await server.Client.GetTunnelDeviceAsync();
        await absentRequest;
        Assert.Null(absent.Value);
    }

    [Theory]
    [InlineData("""{"tun":{"enable":true,"device":"en0"}}""")]
    [InlineData("""{"tun":{"enable":true,"device":"utun00"}}""")]
    [InlineData("""{"tun":{"enable":true,"device":"utun12345"}}""")]
    [InlineData("""{"tun":{"enable":true,"device":"../utun0"}}""")]
    [InlineData("""{"tun":{"enable":true,"device":""}}""")]
    [InlineData("""{"tun":{"enable":true,"device":"utun1"},"tun":{"enable":false}}""")]
    [InlineData("""{"tun":{"\u0065nable":true,"device":"utun1"}}""")]
    [InlineData("""{"tun":{"enable":true,"device":"\uD800"}}""")]
    public async Task TunnelDeviceRefusesMalformedSpoofedOrAmbiguousConfigsPayload(string payload)
    {
        using var server = new Controller(SocketPath, ActivePath);
        var request = server.ReplyAsync(payload);
        var result = await server.Client.GetTunnelDeviceAsync();
        await request;
        Assert.IsType<UnavailableError>(result.Error);
    }

    [Theory]
    [InlineData(65536, true)]
    [InlineData(65537, false)]
    public async Task TunnelDeviceResponseIsBoundedAtSixtyFourKilobytes(int bytes, bool accepted)
    {
        using var server = new Controller(SocketPath, ActivePath);
        const string payload = """{"tun":{"enable":true,"device":"utun12"}}""";
        var request = server.ReplyAsync(payload.PadRight(bytes), omitLength: true);
        var result = await server.Client.GetTunnelDeviceAsync();
        await request;
        if (accepted)
        {
            Assert.Equal("utun12", result.Value);
        }
        else
        {
            Assert.IsType<UnavailableError>(result.Error);
        }
    }

    private sealed record Request(string Line, string Body);

    private sealed class Controller : IDisposable
    {
        private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(5));
        public MihomoSocketControllerClient Client { get; }

        public Controller(string path, string active)
        {
            _listener.Bind(new UnixDomainSocketEndPoint(path));
            _listener.Listen(4);
            Client = new(path, active, TimeSpan.FromSeconds(2));
        }

        public void AssertNoConnection() => Assert.False(_listener.Poll(0, SelectMode.SelectRead));

        public async Task<Request> ReplyAsync(string json, int status = 200, bool omitLength = false)
        {
            var token = _stop.Token;
            using var peer = await _listener.AcceptAsync(token);
            using var stream = new NetworkStream(peer);
            using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var line = await reader.ReadLineAsync(token) ?? throw new EndOfStreamException();
            var length = 0;
            while (await reader.ReadLineAsync(token) is { Length: > 0 } header)
            {
                if (header.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    length = int.Parse(header.AsSpan("Content-Length:".Length), CultureInfo.InvariantCulture);
                }
            }

            Assert.InRange(length, 0, 4096);
            var body = new char[length];
            if (length != 0)
            {
                Assert.Equal(length, await reader.ReadBlockAsync(body, token));
            }

            var size = omitLength ? "" : $"Content-Length: {Encoding.UTF8.GetByteCount(json)}\r\n";
            var response = $"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\n" +
                $"{size}Connection: close\r\n\r\n{json}";
            await stream.WriteAsync(Encoding.UTF8.GetBytes(response), token);
            return new Request(line, new string(body));
        }

        public void Dispose()
        {
            Client.Dispose();
            _stop.Cancel();
            _listener.Dispose();
            _stop.Dispose();
        }
    }

    [Fact]
    public void BinaryPinCoversEveryByteAndTheExactLengthAndRejectsLinks()
    {
        var bytes = MachHeader();
        var path = FilePath("engine");
        File.WriteAllBytes(path, bytes);
        var digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
        Assert.Equal(digest, MihomoBinaryVerifier.Verify(path, digest, bytes.Length).Value);
        Assert.IsType<BinaryIntegrityError>(MihomoBinaryVerifier.Verify(path, digest, bytes.Length + 1).Error);
        Assert.IsType<BinaryIntegrityError>(MihomoBinaryVerifier.Verify(path, new string('0', 64), bytes.Length).Error);
        var link = FilePath("link");
        File.CreateSymbolicLink(link, path);
        Assert.IsType<BinaryIntegrityError>(MihomoBinaryVerifier.Verify(link, digest, bytes.Length).Error);

        bytes[^1] ^= 1;
        File.WriteAllBytes(path, bytes);
        Assert.IsType<BinaryIntegrityError>(MihomoBinaryVerifier.Verify(path, digest, bytes.Length).Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(12)]
    public void CorrectPinCannotAuthorizeBadMagicWrongArchitectureOrNonExecutable(int offset)
    {
        var bytes = MachHeader();
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(offset), offset switch
        {
            4 => RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x01000007 : 0x0100000c,
            12 => 6,
            _ => 0,
        });
        var path = FilePath("engine");
        File.WriteAllBytes(path, bytes);
        var digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
        Assert.IsType<BinaryIntegrityError>(MihomoBinaryVerifier.Verify(path, digest, bytes.Length).Error);
    }

    private static byte[] MachHeader()
    {
        var bytes = new byte[64];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, 0xfeedfacf);
        var cpu = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x0100000c : 0x01000007;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4), cpu);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(12), 2);
        return bytes;
    }

    [Fact]
    public void LogRetainsOnlyAuthoredClassificationsForBothStreams()
    {
        var path = FilePath("engine.log");
        var sink = new BoundedRotatingLogSink(path, new FixedClock());
        sink.Write("Authorization: Bearer fake-token"u8, standardError: true);
        sink.Write("unknown raw diagnostic for example.invalid"u8, standardError: false);
        Assert.Equal([
            "1970-01-01T00:00:00.0000000+00:00 stderr [credentials redacted]",
            "1970-01-01T00:00:00.0000000+00:00 stdout [output withheld]",
        ], File.ReadAllLines(path));
    }

    [Fact]
    public void LogRotatesFullSparseFilesAndEvictsTheOldestAtFiveFiles()
    {
        const long limit = 10 * 1024 * 1024;
        var path = FilePath("engine.log");
        var sink = new BoundedRotatingLogSink(path, new FixedClock());
        sink.Write("seed"u8, false);
        for (byte generation = 1; generation <= 6; ++generation)
        {
            using (var file = File.OpenWrite(path))
            {
                file.WriteByte(generation);
                file.SetLength(limit);
            }

            sink.Write("secret=fake"u8, true);
            var files = _directory.GetFiles();
            Assert.Equal(Math.Min(generation + 1, 5), files.Length);
            Assert.All(files, file => Assert.InRange(file.Length, 1, limit));
            Assert.True(files.Sum(file => file.Length) <= 5 * limit);
            Assert.Equal("1970-01-01T00:00:00.0000000+00:00 stderr [credentials redacted]", Assert.Single(File.ReadAllLines(path)));
        }

        for (var i = 1; i <= 4; ++i)
        {
            using var prior = File.OpenRead($"{path}.{i}");
            Assert.Equal(7 - i, prior.ReadByte());
        }
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch;
    }

    private const string StrategyTwo = """
        mixed-port: 7890
        allow-lan: false
        mode: rule
        geo-auto-update: false
        geodata-mode: false
        tun:
          enable: true
          stack: system
          auto-route: true
          auto-detect-interface: true
          dns-mode: disabled
          route-address:
            - 1.0.0.0/9
            - 1.128.0.0/9
            - 2.0.0.0/8
            - 3.0.0.0/8
            - 4.0.0.0/7
            - 6.0.0.0/7
            - 8.0.0.0/6
            - 12.0.0.0/6
            - 16.0.0.0/5
            - 24.0.0.0/5
            - 32.0.0.0/4
            - 48.0.0.0/4
            - 64.0.0.0/3
            - 96.0.0.0/3
            - 128.0.0.0/2
            - 192.0.0.0/2
            - "2000::/4"
            - "3000::/4"
            - "fc00::/8"
            - "fd00::/8"
        rules:
          - MATCH,DIRECT
        """;

    private EngineExecutable MissingEngine => new(FilePath("absent"), new string('0', 64));
    private string Providers => FilePath("providers");

    private async Task<UnitResult> ValidateAsync(string yaml, EngineExecutable engine, TimeProvider clock)
    {
        var path = FilePath("input.yaml");
        await File.WriteAllTextAsync(path, yaml);
        var assets = Directory.CreateDirectory(FilePath("geodata"));
        return await new MihomoOfflineValidator(clock).ValidateAsync(engine, path, Providers, assets.FullName);
    }

    [Theory]
    [InlineData("external-controller: 127.0.0.1:9090")]
    [InlineData("secret: fake")]
    [InlineData("proxy-providers:\n  remote:\n    type: http\n    path: '{root}/remote.yaml'")]
    [InlineData("bind-address: \"*\"")]
    public async Task IndependentSchemaCheckRefusesForbiddenConfigurationBeforeProcessStart(string extra)
    {
        var yaml = StrategyTwo + "\n" + extra.Replace("{root}", Providers, StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(StrategyTwo, Providers).IsSuccess);
        Assert.IsType<SecurityViolationError>(MihomoConfigVerifier.VerifyYaml(yaml, Providers).Error);
        var clock = new ValidationClock();
        var result = await ValidateAsync(yaml, MissingEngine, clock);
        Assert.IsType<ValidationFailedError>(result.Error);
        Assert.False(clock.Started);
    }

    [Fact]
    public async Task MissingCountryDatabaseRefusesGeoIpBeforeCheckingTheExecutable()
    {
        var yaml = StrategyTwo.Replace("- MATCH,DIRECT", "- GEOIP,CN,DIRECT\n  - MATCH,DIRECT", StringComparison.Ordinal);
        Assert.True(MihomoConfigVerifier.VerifyYaml(yaml, Providers).IsSuccess);
        var clock = new ValidationClock();
        var result = await ValidateAsync(yaml, MissingEngine, clock);
        Assert.IsType<BusinessRuleError>(result.Error);
        Assert.False(clock.Started);
    }

    private const string HomebrewEngine = "/opt/homebrew/bin/mihomo";

    private sealed class HomebrewFactAttribute : FactAttribute
    {
        public HomebrewFactAttribute()
        {
            if (!File.Exists(HomebrewEngine))
            {
                Skip = "The local Homebrew mihomo executable is unavailable.";
            }
        }
    }

    [HomebrewFact]
    public async Task SandboxedOfflineValidationRemovesTheDisposableEngineHomeAndCache()
    {
        // Homebrew uses a symlink and may have a different owner. Pin the original and
        // pass its unmodified bytes via a private regular file owned by the test account.
        var path = FilePath("engine");
        using var source = File.OpenRead(HomebrewEngine);
        var digest = Convert.ToHexStringLower(await SHA256.HashDataAsync(source));
        source.Position = 0;
        await using (var copy = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
        }))
        {
            await source.CopyToAsync(copy);
        }

        var clock = new ValidationClock();
        var result = await ValidateAsync(StrategyTwo, new(path, digest, source.Length), clock);
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
        Assert.True(clock.Started);
        var home = Assert.Single(clock.CreatedHomes);
        Assert.False(Directory.Exists(home));
        Assert.False(File.Exists(Path.Combine(home, "cache.db")));
        Assert.False(File.Exists(FilePath("cache.db")));
    }

    [HomebrewFact]
    public async Task CompiledConfigurationsForGuardTunnelAutoRouteAndSystemProxyPassSandboxedMihomoOfflineValidation()
    {
        var engine = await CopyHomebrewEngineAsync();
        var compiler = new MihomoConfigCompiler();
        var clock = TimeProvider.System;
        var cases = new[]
        {
            BuildCanonicalConfig(clock, TrafficMode.Tun, GuardMode.GuardTunnel, proxyPort: 7890, dnsEnabled: true, ["Tokyo 01"]),
            BuildCanonicalConfig(clock, TrafficMode.Tun, GuardMode.Off, proxyPort: 7890, dnsEnabled: true, ["Tokyo 01"]),
            BuildCanonicalConfig(clock, TrafficMode.SystemProxy, GuardMode.Off, proxyPort: 7890, dnsEnabled: false, ["Tokyo 01"]),
        };

        foreach (var config in cases)
        {
            var compiled = compiler.Compile(config, new Dictionary<SecretReference, string>());
            Assert.True(compiled.IsSuccess, compiled.IsFailure ? compiled.Error.Message : null);
            var clockSpy = new ValidationClock();
            var result = await ValidateAsync(compiled.Value.Payload, engine, clockSpy);
            Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
            Assert.True(clockSpy.Started);
        }
    }

    [HomebrewFact]
    public async Task LiveHomebrewMihomoControllerIntegrationExercisesAllSixAllowlistedEndpoints()
    {
        var engine = await CopyHomebrewEngineAsync();
        var proxyPort = ReserveUnusedLoopbackPort();
        var clock = TimeProvider.System;
        var compiler = new MihomoConfigCompiler();

        // Keep the Unix socket path compact under /private/tmp so sun_path stays well under 104 bytes.
        var runtimeDir = Path.Combine("/private/tmp", "sb-mh-" + Guid.NewGuid().ToString("N")[..10]);
        var engineDir = Path.Combine(runtimeDir, "engine");
        var homeDir = Path.Combine(engineDir, "home");
        var providersDir = Path.Combine(engineDir, "providers");
        var ruleProvidersDir = Path.Combine(providersDir, "rule");
        var rev1Dir = Path.Combine(engineDir, "revisions", "rev-1");
        var rev2Dir = Path.Combine(engineDir, "revisions", "rev-2");
        var sockDir = Path.Combine(runtimeDir, "sock");
        var launchPath = Path.Combine(engineDir, "launch.yaml");
        var activePath = Path.Combine(engineDir, "active.yaml");
        var sockPath = Path.Combine(sockDir, "mihomo.sock");
        var logPath = Path.Combine(runtimeDir, "engine.log");

        foreach (var dir in new[] { runtimeDir, engineDir, homeDir, providersDir, ruleProvidersDir, rev1Dir, rev2Dir, sockDir })
        {
            Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        var ruleProviderFile = MihomoConfigCompiler.BuildMaterializedProviderPath(providersDir, "rule", "sample", "yaml");
        await File.WriteAllTextAsync(ruleProviderFile, "payload:\n  - DOMAIN,sample.example.test\n");

        var initialConfig = BuildCanonicalConfig(clock, TrafficMode.SystemProxy, GuardMode.Off, proxyPort, dnsEnabled: false,
            ["Tokyo 01", "Singapore 01"], includeRuleProvider: true);
        var initialYaml = compiler.Compile(initialConfig, new Dictionary<SecretReference, string>(),
            materializedProviderRootPath: providersDir).Value.Payload;
        var rev1ConfigPath = Path.Combine(rev1Dir, "config.yaml");
        await File.WriteAllTextAsync(rev1ConfigPath, initialYaml);
        await File.WriteAllTextAsync(launchPath, initialYaml);
        File.CreateSymbolicLink(activePath, rev1ConfigPath);

        // Also prove MihomoOfflineValidator validates a config referencing local file providers via SAFE_PATHS.
        var offline = await new MihomoOfflineValidator(clock).ValidateAsync(
            engine, rev1ConfigPath, providersDir, homeDir);
        Assert.True(offline.IsSuccess, offline.IsFailure ? offline.Error.Message : null);

        var launcher = new MihomoProcessLauncher(homeDir, launchPath, sockPath, logPath, clock);
        var exited = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        launcher.Exited += (_, code) => exited.TrySetResult(code);

        int? pid = null;
        try
        {
            var started = launcher.Start(engine, generation: 1);
            Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Message : null);
            pid = started.Value;

            using var client = new MihomoSocketControllerClient(sockPath, activePath, TimeSpan.FromSeconds(3), clock);

            // 1. GET /version
            string? version = null;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            while (!deadline.IsCancellationRequested)
            {
                var probe = await client.GetVersionAsync(deadline.Token);
                if (probe.TryGetValue(out var observed) && !string.IsNullOrWhiteSpace(observed))
                {
                    version = observed;
                    break;
                }

                await Task.Delay(50, deadline.Token);
            }

            Assert.False(string.IsNullOrWhiteSpace(version));

            // 1b. Kernel libproc listener verification against the live mihomo PID (bound port vs unbound port vs wrong PID).
            var unusedPort = ReserveUnusedLoopbackPort();
            var listenerCheck = MacNetworkAdapter.VerifyEngineProxyListenersCore(pid.Value, proxyPort, proxyPort);
            Assert.True(listenerCheck.IsSuccess, listenerCheck.IsFailure ? listenerCheck.Error.Message : null);
            Assert.IsType<UnavailableError>(MacNetworkAdapter.VerifyEngineProxyListenersCore(pid.Value, unusedPort, null).Error);
            Assert.IsType<UnavailableError>(MacNetworkAdapter.VerifyEngineProxyListenersCore(Environment.ProcessId, proxyPort, null).Error);

            // 2. GET /configs (6th allowlisted read-only call: confirms real mihomo v1.19.35 JSON passes strict validation)
            var tunnelDevice = await client.GetTunnelDeviceAsync(deadline.Token);
            Assert.True(tunnelDevice.IsSuccess, tunnelDevice.IsFailure ? tunnelDevice.Error.Message : null);
            Assert.Null(tunnelDevice.Value);

            // 3. GET /proxies
            var groups = await client.GetProxyGroupSnapshotsAsync(deadline.Token);
            Assert.True(groups.IsSuccess, groups.IsFailure ? groups.Error.Message : null);
            var work = Assert.Single(groups.Value, static g => g.Name == "Work");
            Assert.Equal("Selector", work.Type);
            Assert.Equal(["Tokyo 01", "Singapore 01"], work.Members);
            Assert.Equal("Tokyo 01", work.SelectedNow);

            // 4. PUT /proxies/{group} + read-back verification
            var selected = await client.SelectProxyAsync("Work", "Singapore 01", deadline.Token);
            Assert.True(selected.IsSuccess, selected.IsFailure ? selected.Error.Message : null);
            var afterSelect = await client.GetProxyGroupSnapshotsAsync(deadline.Token);
            var updatedWork = Assert.Single(afterSelect.Value, static g => g.Name == "Work");
            Assert.Equal("Singapore 01", updatedWork.SelectedNow);

            // 5. PUT /configs?force=true (hot-reload across symlink active.yaml -> rev-2/config.yaml with a new exit member)
            var revisedConfig = BuildCanonicalConfig(clock, TrafficMode.SystemProxy, GuardMode.Off, proxyPort, dnsEnabled: false,
                ["Tokyo 01", "Singapore 01", "Osaka 01"], includeRuleProvider: true);
            var revisedYaml = compiler.Compile(revisedConfig, new Dictionary<SecretReference, string>(),
                materializedProviderRootPath: providersDir).Value.Payload;
            var rev2ConfigPath = Path.Combine(rev2Dir, "config.yaml");
            await File.WriteAllTextAsync(rev2ConfigPath, revisedYaml, deadline.Token);
            File.Delete(activePath);
            File.CreateSymbolicLink(activePath, rev2ConfigPath);

            var reloaded = await client.HotReloadActiveConfigAsync(activePath, deadline.Token);
            Assert.True(reloaded.IsSuccess, reloaded.IsFailure ? reloaded.Error.Message : null);

            var afterReload = await client.GetProxyGroupSnapshotsAsync(deadline.Token);
            var reloadedWork = Assert.Single(afterReload.Value, static g => g.Name == "Work");
            Assert.Equal(["Tokyo 01", "Singapore 01", "Osaka 01"], reloadedWork.Members);

            var deviceAfterReload = await client.GetTunnelDeviceAsync(deadline.Token);
            Assert.True(deviceAfterReload.IsSuccess);
            Assert.Null(deviceAfterReload.Value);

            var listenerAfterReload = MacNetworkAdapter.VerifyEngineProxyListenersCore(pid.Value, proxyPort, proxyPort);
            Assert.True(listenerAfterReload.IsSuccess, listenerAfterReload.IsFailure ? listenerAfterReload.Error.Message : null);

            // 6. GET /proxies/{exit}/delay refuses targeting a proxy group after consulting real GET /proxies
            var groupDelay = await client.TestSingleExitDelayAsync("Work", Probe, TimeSpan.FromSeconds(1), deadline.Token);
            Assert.IsType<InvalidValueError>(groupDelay.Error);
        }
        finally
        {
            if (pid is { } runningPid)
            {
                launcher.SendSigTerm(runningPid);
                var finished = await Task.WhenAny(exited.Task, Task.Delay(TimeSpan.FromSeconds(3)));
                if (finished != exited.Task)
                {
                    launcher.SendSigKill(runningPid);
                    await Task.WhenAny(exited.Task, Task.Delay(TimeSpan.FromSeconds(2)));
                }
            }

            if (Directory.Exists(runtimeDir))
            {
                Directory.Delete(runtimeDir, recursive: true);
            }
        }
    }

    private async Task<EngineExecutable> CopyHomebrewEngineAsync()
    {
        var path = FilePath("engine-" + Guid.NewGuid().ToString("N")[..8]);
        using var source = File.OpenRead(HomebrewEngine);
        var digest = Convert.ToHexStringLower(await SHA256.HashDataAsync(source));
        source.Position = 0;
        await using (var copy = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
        }))
        {
            await source.CopyToAsync(copy);
        }

        return new EngineExecutable(path, digest, source.Length);
    }

    private static int ReserveUnusedLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static NetworkConfiguration BuildCanonicalConfig(
        TimeProvider clock,
        TrafficMode trafficMode,
        GuardMode guardMode,
        int proxyPort,
        bool dnsEnabled,
        string[] exitNames,
        bool includeRuleProvider = false)
    {
        var traffic = TrafficSettings.Create(
            trafficMode,
            guardMode,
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
            EngineLogLevel.Warning,
            unifiedDelay: true,
            tcpConcurrent: true,
            keepAliveIntervalSeconds: 30,
            geodataMode: false).Value;
        var tunnel = TunnelSettings.Create(
            enable: trafficMode == TrafficMode.Tun,
            TunnelStack.System,
            autoRoute: trafficMode == TrafficMode.Tun && guardMode == GuardMode.Off,
            autoRedirect: false,
            autoDetectInterface: true,
            strictRoute: false,
            mtu: 9000,
            dnsHijack: GuardRoutePolicy.DefaultDnsHijackEndpoints,
            routeAddresses: [],
            routeExcludeAddresses: [],
            endpointIndependentNat: true).Value;
        var dns = dnsEnabled
            ? DnsSettings.CreateDefault()
            : DnsSettings.Create(
                enable: false,
                listen: LoopbackListenEndpoint.Default,
                ipv6: false,
                resolutionMode: DnsResolutionMode.SyntheticIp,
                syntheticIpPool: GuardRoutePolicy.DefaultSyntheticIpPool,
                syntheticIpBypassPatterns: GuardRoutePolicy.DefaultSyntheticIpBypassPatterns,
                defaultNameservers: GuardRoutePolicy.DefaultBootstrapNameservers,
                proxyServerNameservers: [],
                nameservers: GuardRoutePolicy.DefaultNameservers,
                fallback: [],
                fallbackFilter: DnsFallbackFilterSettings.CreateDefault()).Value;

        var exits = exitNames
            .Select((name, index) => ExitSpec.Create(
                EntityId.NewGuidV7(clock),
                ProxyName.Create(name).Value,
                ExitProtocol.Socks5,
                HostEndpoint.Create($"198.51.100.{10 + index}").Value,
                ListenPort.Create(1080).Value,
                udp: false,
                excludeFromAutoProbe: true,
                Socks5ExitOptions.Create(tls: false, udp: false).Value).Value)
            .ToArray();
        var group = ProxyGroupSpec.Create(
            EntityId.NewGuidV7(clock),
            GroupName.Create("Work").Value,
            ProxyGroupKind.Select,
            exits.Select(static e => e.Name).ToArray(),
            []).Value;
        RuleProviderSpec[] ruleProviders = !includeRuleProvider
            ? []
            : [RuleProviderSpec.Create(
                EntityId.NewGuidV7(clock),
                ProviderName.Create("sample").Value,
                ProviderSourceKind.LocalFile,
                RuleSetBehavior.Classical,
                RuleSetFormat.Structured,
                localFilePath: SafeRelativeFilePath.Create("sample.yaml").Value,
                refreshIntervalSeconds: 3600).Value];
        var rules = !includeRuleProvider
            ? new RoutingRule[]
            {
                LeafRoutingRule.CreateMatch(group.Name.ToProxyName()).Value,
            }
            : new RoutingRule[]
            {
                LeafRoutingRule.Create(RuleKind.RuleSet, "sample", group.Name.ToProxyName()).Value,
                LeafRoutingRule.CreateMatch(group.Name.ToProxyName()).Value,
            };

        return NetworkConfiguration.Create(
            traffic,
            basic,
            EngineProfileSettings.CreateDefault(),
            tunnel,
            dns,
            SnifferSettings.CreateDefault(),
            exits,
            proxyProviders: [],
            ruleProviders,
            proxyGroups: [group],
            rules,
            clock).Value;
    }

    // The validator arms its deadline after staging and immediately before Process.Start.
    // Observe its temporary home at that point, while even a fast validation still owns it.
    private sealed class ValidationClock : TimeProvider
    {
        private readonly string[] _before = Homes();
        public bool Started { get; private set; }
        public string[] CreatedHomes { get; private set; } = [];

        private static string[] Homes() => Directory.GetDirectories(Path.GetTempPath(), "switchboard-validation-*");

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Started = true;
            CreatedHomes = Homes().Except(_before).ToArray();
            return base.CreateTimer(callback, state, dueTime, period);
        }
    }
}
