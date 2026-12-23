using System.Buffers.Binary;
using System.Diagnostics;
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
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.Runtime;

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

    [Fact]
    public async Task OfflineValidatorRejectsClassicalRuleProviderWithMissingOrCorruptGeodataBeforeExecutable()
    {
        var ruleProvidersDir = Path.Combine(Providers, "rule");
        Directory.CreateDirectory(ruleProvidersDir);
        var providerPath = Path.Combine(ruleProvidersDir, "geo-classic.yaml");
        await File.WriteAllTextAsync(providerPath, "payload:\n  - \"GEOSITE,cn\"\n");

        var yaml = StrategyTwo
            .Replace("rules:\n", $"rule-providers:\n  geo:\n    type: file\n    behavior: classical\n    format: yaml\n    path: \"{providerPath}\"\nrules:\n", StringComparison.Ordinal)
            .Replace("- MATCH,DIRECT", "- \"RULE-SET,geo,DIRECT\"\n  - MATCH,DIRECT", StringComparison.Ordinal);

        Assert.True(MihomoConfigVerifier.VerifyYaml(yaml, Providers).IsSuccess);
        var geodataDir = FilePath("geodata-h04");
        Directory.CreateDirectory(geodataDir);
        var configPath = FilePath("geo-provider.yaml");
        await File.WriteAllTextAsync(configPath, yaml);

        var clock = new ValidationClock();
        var validator = new MihomoOfflineValidator(clock);

        // Missing geosite.dat must refuse before checking or launching the engine.
        var missing = await validator.ValidateAsync(MissingEngine, configPath, Providers, geodataDir);
        Assert.IsType<BusinessRuleError>(missing.Error);
        Assert.False(clock.Started);

        // Corrupt geosite.dat must also refuse before launching the engine.
        await File.WriteAllBytesAsync(Path.Combine(geodataDir, "geosite.dat"), "corrupt-not-protobuf"u8.ToArray());
        var corrupt = await validator.ValidateAsync(MissingEngine, configPath, Providers, geodataDir);
        Assert.IsType<SecurityViolationError>(corrupt.Error);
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

    [Theory]
    [InlineData("http://www.gstatic.com/generate_204")]
    [InlineData("https://10.0.0.1/probe")]
    [InlineData("https://192.168.1.1/probe")]
    [InlineData("https://100.64.0.1/probe")]
    [InlineData("https://[fd00::1]/probe")]
    [InlineData("https://router.local/probe")]
    [InlineData("https://service.internal/probe")]
    [InlineData("https://user@example.com/probe")]
    public async Task DelayTestRejectsNonHttpsPrivateLocalAndUserInfoUrlsAtRootControllerBoundary(string badUrl)
    {
        var socketPath = FilePath("unused.sock");
        using var client = new MihomoSocketControllerClient(socketPath, FilePath("active.yaml"));
        var result = await client.TestSingleExitDelayAsync("Tokyo-01", badUrl, TimeSpan.FromSeconds(1));
        Assert.IsType<InvalidValueError>(result.Error);
    }

    [HomebrewFact]
    public async Task OfflineValidatorAndLiveMihomoAcceptRealMinimalMmdbAndProtobufGeodataFixtures()
    {
        var engine = await CopyHomebrewEngineAsync();
        var geodataDir = FilePath("geodata-live");
        var providersDir = FilePath("providers-live");
        Directory.CreateDirectory(geodataDir);
        Directory.CreateDirectory(providersDir);

        var countryMmdb = BuildMinimalMmdb("GeoLite2-Country");
        var asnMmdb = BuildMinimalMmdb("GeoLite2-ASN");
        byte[] geoIpDat =
        [
            0x0A, 0x10,
            0x0A, 0x02, (byte)'C', (byte)'N',
            0x12, 0x08, 0x0A, 0x04, 198, 51, 100, 0, 0x10, 24,
            0x18, 0x00,
        ];
        byte[] geoSiteDat =
        [
            0x0A, 0x14,
            0x0A, 0x02, (byte)'C', (byte)'N',
            0x12, 0x0E, 0x08, 0x02, 0x12, 0x0A, .. "example.cn"u8,
        ];

        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.CountryMmdb, countryMmdb).IsSuccess);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.AsnMmdb, asnMmdb).IsSuccess);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoIp, geoIpDat).IsSuccess);
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, geoSiteDat).IsSuccess);

        await File.WriteAllBytesAsync(Path.Combine(geodataDir, "country.mmdb"), countryMmdb);
        await File.WriteAllBytesAsync(Path.Combine(geodataDir, "asn.mmdb"), asnMmdb);
        await File.WriteAllBytesAsync(Path.Combine(geodataDir, "geoip.dat"), geoIpDat);
        await File.WriteAllBytesAsync(Path.Combine(geodataDir, "geosite.dat"), geoSiteDat);

        var validator = new MihomoOfflineValidator(TimeProvider.System);
        foreach (var geodataMode in new[] { false, true })
        {
            var cfgPath = FilePath($"geo-{(geodataMode ? "dat" : "mmdb")}.yaml");
            var yaml = $"""
                mixed-port: 7890
                allow-lan: false
                bind-address: "127.0.0.1"
                mode: rule
                ipv6: false
                log-level: warning
                unified-delay: true
                tcp-concurrent: true
                keep-alive-interval: 30
                geodata-mode: {(geodataMode ? "true" : "false")}
                geo-auto-update: false
                rules:
                  - "GEOIP,CN,DIRECT"
                  - "GEOSITE,cn,DIRECT"
                  - "IP-ASN,13335,DIRECT"
                  - "MATCH,DIRECT"
                """;
            await File.WriteAllTextAsync(cfgPath, yaml);
            var validated = await validator.ValidateAsync(engine, cfgPath, providersDir, geodataDir);
            Assert.True(validated.IsSuccess, validated.IsFailure ? validated.Error.Message : null);
        }

        // Also prove MacRootRuntimeServices.ValidateStagedGeodataOfflineAsync accepts all 4 valid fixtures and rejects
        // upstream-incompatible ones (US-only dat, bad GeoSite regex) live against pinned Homebrew mihomo inside sandbox-exec.
        var sandboxPrefix = FilePath("root-geoval");
        var rootLayout = new SwitchBoard.Root.Layout.RootLayout(sandboxPrefix);
        var rootFiles = new SwitchBoard.Root.MacOS.Native.RootFilesystem(sandboxPrefix);
        rootFiles.EnsureDirectory(rootLayout.EngineProvidersDir);
        using var runtime = new SwitchBoard.Root.Runtime.MacRootRuntimeServices(rootLayout, rootFiles, TimeProvider.System, engine);
        Assert.True((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.CountryMmdb, countryMmdb, CancellationToken.None)).IsSuccess);
        Assert.True((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.AsnMmdb, asnMmdb, CancellationToken.None)).IsSuccess);
        Assert.True((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoIp, geoIpDat, CancellationToken.None)).IsSuccess);
        Assert.True((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, geoSiteDat, CancellationToken.None)).IsSuccess);

        byte[] usOnly = [0x0A, 0x04, 0x0A, 0x02, (byte)'U', (byte)'S'];
        byte[] badRegex = [0x0A, 0x0B, 0x0A, 0x02, (byte)'C', (byte)'N', 0x12, 0x05, 0x08, 0x01, 0x12, 0x01, (byte)'['];
        Assert.IsType<SecurityViolationError>((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoIp, usOnly, CancellationToken.None)).Error);
        Assert.IsType<SecurityViolationError>((await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, badRegex, CancellationToken.None)).Error);

        // Prove Layer-1 (.NET Regex) vs Layer-2 (Go RE2 inside sandbox-exec mihomo -t) divergence AND engine-bound receipt enforcement:
        // "a{1001}" is accepted by .NET Regex (Layer-1), yet rejected by mihomo's Go RE2 parser ("invalid repeat count: {1001}").
        byte[] goRe2IncompatibleGeoSite =
        [
            0x0A, 0x11,
            0x0A, 0x02, (byte)'C', (byte)'N',
            0x12, 0x0B, 0x08, 0x01, 0x12, 0x07, .. "a{1001}"u8,
        ];
        Assert.True(MihomoGeodataCatalog.VerifyGeodataIntegrity(GeodataKind.GeoSite, goRe2IncompatibleGeoSite).IsSuccess);
        Assert.IsType<SecurityViolationError>(
            (await runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, goRe2IncompatibleGeoSite, CancellationToken.None)).Error);

        var promoter = new SwitchBoard.Root.Storage.StagedAssetPromoter(rootLayout, rootFiles);
        string Stage(byte[] content)
        {
            var stagedPath = Path.Combine(sandboxPrefix, "staged-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(sandboxPrefix);
            File.WriteAllBytes(stagedPath, content);
            File.SetUnixFileMode(stagedPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return stagedPath;
        }

        static string Sha256Hex(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

        // 1. Installing valid geosite.dat records the engine-bound .verified.json receipt and mirrors into engine/home/.
        var installedGeoSite = await promoter.InstallGeodataAsync(
            GeodataKind.GeoSite,
            Stage(geoSiteDat),
            Sha256Hex(geoSiteDat),
            (bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, bytes, token),
            CancellationToken.None);
        Assert.True(installedGeoSite.IsSuccess, installedGeoSite.IsFailure ? installedGeoSite.Error.Message : null);
        var geoSiteAsset = MihomoGeodataCatalog.Find(GeodataKind.GeoSite)!.Value;
        Assert.True(SwitchBoard.Root.Storage.StagedAssetPromoter.HasValidVerificationReceipt(
            rootLayout, rootFiles, geoSiteAsset, Sha256Hex(geoSiteDat), engine.Sha256Hex));
        Assert.True(rootFiles.VerifyRegularFile(rootLayout.EngineHomeDir + "/geosite.dat"));

        // 2. Overwriting engine/geodata/geosite.dat with a Layer-1-valid but Go-RE2-incompatible file breaks the receipt;
        //    subsequent provider promotion MUST re-run sandbox-exec mihomo -t, fail closed, and purge engine/home/ + receipt.
        rootFiles.PlaceFileAtomically(rootLayout.EngineGeodataDir + "/geosite.dat", goRe2IncompatibleGeoSite);
        var geoSiteRule = "payload:\n  - \"GEOSITE,cn\"\n"u8.ToArray();
        var providerBlocked = await promoter.InstallProviderAsync(
            "rule",
            "geo-re2.yaml",
            Stage(geoSiteRule),
            Sha256Hex(geoSiteRule),
            authoritativeActiveRevision: 0,
            offlineVerifyGeodata: (kind, bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
            resolveCurrentEngineDigest: runtime.ResolveVerifiedEngineDigestForGeodata,
            ct: CancellationToken.None);
        Assert.IsType<BusinessRuleError>(providerBlocked.Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));
        Assert.False(rootFiles.Exists(SwitchBoard.Root.Storage.StagedAssetPromoter.VerificationReceiptPath(rootLayout, geoSiteAsset)));

        // 3. Re-planting a stale engine/home/geosite.dat while engine/geodata/geosite.dat holds goRe2IncompatibleGeoSite
        //    MUST fail both VerifyActiveConfigAssetsAsync() and StartEngineProcessAsync() closed and purge engine/home/geosite.dat.
        var revisions = new SwitchBoard.Root.Storage.RevisionStore(rootLayout, rootFiles);
        var clock = TimeProvider.System;
        var geoSiteCfg = NetworkConfiguration.Create(
            TrafficSettings.Create(TrafficMode.SystemProxy, GuardMode.Off, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), false).Value,
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.Create(false, TunnelStack.System, false, false, true, false, 9000, GuardRoutePolicy.DefaultDnsHijackEndpoints, [], [], true).Value,
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            [], [], [], [],
            [LeafRoutingRule.Create(RuleKind.GeoSite, "cn", ProxyName.Direct).Value, LeafRoutingRule.CreateMatch(ProxyName.Direct).Value],
            clock).Value;
        var geoSiteSnap = SwitchBoard.Network.Internal.Configuration.CanonicalConfigJsonCodec.Serialize(geoSiteCfg);
        var geoSiteCompiled = new MihomoConfigCompiler().Compile(geoSiteCfg, new Dictionary<SecretReference, string>()).Value;
        var geoSiteCand = revisions.CompileCandidate(geoSiteSnap, null, geoSiteCompiled.PayloadSha256Hex, previous: null).Value;
        Assert.True(revisions.WriteStaged(1, geoSiteCand).IsSuccess);
        revisions.SwapActive(1);
        revisions.SaveOutcome(new SwitchBoard.Root.Storage.RevisionOutcomeRecord(1, 0, 1, "Committed", clock.GetUtcNow()));

        rootFiles.PlaceFileAtomically(rootLayout.EngineHomeDir + "/geosite.dat", geoSiteDat);
        Assert.IsType<BusinessRuleError>((await runtime.VerifyActiveConfigAssetsAsync()).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));

        rootFiles.PlaceFileAtomically(rootLayout.EngineHomeDir + "/geosite.dat", geoSiteDat);
        Assert.IsType<BusinessRuleError>((await runtime.StartEngineProcessAsync(engine, generation: 1)).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));

        // 4. Engine-upgrade invalidation: valid geosite.dat with a receipt bound to an older engine digest triggers
        //    fresh sandbox-exec verification against the current pinned engine and refreshes the receipt.
        rootFiles.PlaceFileAtomically(rootLayout.EngineGeodataDir + "/geosite.dat", geoSiteDat);
        SwitchBoard.Root.Storage.StagedAssetPromoter.WriteVerificationReceipt(
            rootLayout, rootFiles, geoSiteAsset, Sha256Hex(geoSiteDat), new string('f', 64));
        var refreshed = await runtime.VerifyActiveConfigAssetsAsync(expectedRevision: 1, allowPendingTransition: false);
        Assert.True(refreshed.IsSuccess, refreshed.IsFailure ? refreshed.Error.Message : null);
        Assert.True(SwitchBoard.Root.Storage.StagedAssetPromoter.HasValidVerificationReceipt(
            rootLayout, rootFiles, geoSiteAsset, Sha256Hex(geoSiteDat), engine.Sha256Hex));

        // 5. Pending revision ambiguity on StartEngineProcessAsync: applying candidate rev 2 while active.yaml is
        //    displaced back to committed rev 1 MUST fail closed; unapproved Pending records MUST also fail closed.
        revisions.SaveOutcome(new SwitchBoard.Root.Storage.RevisionOutcomeRecord(
            1, 0, 2, "Pending", clock.GetUtcNow(), InFlightRevision: 2, IsRollback: false));
        Assert.IsType<SecurityViolationError>(
            (await runtime.StartEngineProcessAsync(engine, generation: 1, expectedRevision: 2, allowPendingTransition: true)).Error);
        Assert.IsType<SecurityViolationError>(
            (await runtime.StartEngineProcessAsync(engine, generation: 1, expectedRevision: 1, allowPendingTransition: false)).Error);
        Assert.IsType<SecurityViolationError>((await runtime.StartEngineProcessAsync(engine, generation: 1)).Error);
        revisions.SaveOutcome(new SwitchBoard.Root.Storage.RevisionOutcomeRecord(1, 0, 1, "Committed", clock.GetUtcNow()));

        // 6. Complete geodata cleanup on every provider-promotion failure path + case-insensitive APFS preservation:
        var receiptPath = SwitchBoard.Root.Storage.StagedAssetPromoter.VerificationReceiptPath(rootLayout, geoSiteAsset);

        // 6a. Missing installed source while stale home copy + receipt exist -> purges both.
        rootFiles.DeleteFileNoFollow(rootLayout.EngineGeodataDir + "/geosite.dat");
        Assert.True(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));
        Assert.True(rootFiles.Exists(receiptPath));
        Assert.IsType<BusinessRuleError>((await promoter.InstallProviderAsync(
            "rule", "geo-missing-src.yaml", Stage(geoSiteRule), Sha256Hex(geoSiteRule),
            authoritativeActiveRevision: 1,
            offlineVerifyGeodata: (kind, bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
            resolveCurrentEngineDigest: runtime.ResolveVerifiedEngineDigestForGeodata,
            ct: CancellationToken.None)).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));
        Assert.False(rootFiles.Exists(receiptPath));

        // 6b. Engine-digest resolution failure -> purges home copy + receipt.
        Assert.True((await promoter.InstallGeodataAsync(
            GeodataKind.GeoSite, Stage(geoSiteDat), Sha256Hex(geoSiteDat),
            (bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, bytes, token),
            CancellationToken.None)).IsSuccess);
        Assert.IsType<BusinessRuleError>((await promoter.InstallProviderAsync(
            "rule", "geo-engine-err.yaml", Stage(geoSiteRule), Sha256Hex(geoSiteRule),
            authoritativeActiveRevision: 1,
            offlineVerifyGeodata: (kind, bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
            resolveCurrentEngineDigest: () => new SecurityViolationError("Synthetic engine digest failure."),
            ct: CancellationToken.None)).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));
        Assert.False(rootFiles.Exists(receiptPath));

        // 6c. Storage failure reading source (symlink in engine/geodata/) -> purges home copy + receipt.
        Assert.True((await promoter.InstallGeodataAsync(
            GeodataKind.GeoSite, Stage(geoSiteDat), Sha256Hex(geoSiteDat),
            (bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.GeoSite, bytes, token),
            CancellationToken.None)).IsSuccess);
        rootFiles.DeleteFileNoFollow(rootLayout.EngineGeodataDir + "/geosite.dat");
        File.CreateSymbolicLink(rootLayout.EngineGeodataDir + "/geosite.dat", rootLayout.EngineHomeDir + "/geosite.dat");
        Assert.IsType<BusinessRuleError>((await promoter.InstallProviderAsync(
            "rule", "geo-symlink-src.yaml", Stage(geoSiteRule), Sha256Hex(geoSiteRule),
            authoritativeActiveRevision: 1,
            offlineVerifyGeodata: (kind, bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
            resolveCurrentEngineDigest: runtime.ResolveVerifiedEngineDigestForGeodata,
            ct: CancellationToken.None)).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/geosite.dat"));
        Assert.False(rootFiles.Exists(receiptPath));

        // 6d. Case-insensitive APFS preservation: cleanup of CountryMmdb purges engine/home/Country.mmdb and
        //     country.mmdb.verified.json while preserving installed engine/geodata/country.mmdb untouched.
        var countryAsset = MihomoGeodataCatalog.Find(GeodataKind.CountryMmdb)!.Value;
        var countryReceiptPath = SwitchBoard.Root.Storage.StagedAssetPromoter.VerificationReceiptPath(rootLayout, countryAsset);
        Assert.True((await promoter.InstallGeodataAsync(
            GeodataKind.CountryMmdb, Stage(countryMmdb), Sha256Hex(countryMmdb),
            (bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(GeodataKind.CountryMmdb, bytes, token),
            CancellationToken.None)).IsSuccess);
        var geoIpRule = "payload:\n  - \"GEOIP,CN\"\n"u8.ToArray();
        Assert.IsType<BusinessRuleError>((await promoter.InstallProviderAsync(
            "rule", "geo-mmdb-preserve.yaml", Stage(geoIpRule), Sha256Hex(geoIpRule),
            authoritativeActiveRevision: 1,
            offlineVerifyGeodata: (kind, bytes, token) => runtime.ValidateStagedGeodataOfflineAsync(kind, bytes, token),
            resolveCurrentEngineDigest: () => new SecurityViolationError("Synthetic engine digest failure."),
            ct: CancellationToken.None)).Error);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/Country.mmdb"));
        Assert.False(rootFiles.Exists(countryReceiptPath));
        Assert.Equal(countryMmdb, rootFiles.ReadFileBounded(rootLayout.EngineGeodataDir + "/country.mmdb", MihomoGeodataCatalog.MaxAssetBytes));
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

    [Theory]
    [InlineData(0x3FF, 0u, 0u, false)]
    [InlineData(0x43FF, 0u, 0u, false)]
    [InlineData(0x3FF, 501u, 501u, false)]
    [InlineData(0x1FD, 0u, 0u, false)]
    [InlineData(0x41FD, 0u, 0u, false)]
    [InlineData(0x1FD, 501u, 501u, false)]
    [InlineData(0x1EF, 0u, 0u, false)]
    [InlineData(0x1C0, 0u, 0u, true)]
    [InlineData(0x41C0, 0u, 0u, true)]
    [InlineData(0x1C0, 501u, 501u, true)]
    [InlineData(0x1ED, 0u, 0u, true)]
    [InlineData(0x41ED, 0u, 0u, true)]
    [InlineData(0x1ED, 501u, 501u, true)]
    [InlineData(0x1C0, 501u, 0u, false)]
    [InlineData(0x1C0, 0u, 501u, false)]
    [InlineData(0x1ED, 501u, 0u, false)]
    [InlineData(0x1ED, 0u, 501u, false)]
    public void ParentDirectoryStatusRejectsUnsafeModesAndMismatchedOwnersAndAcceptsPrivateOrSafeModes(
        ushort mode, uint owner, uint expectedOwner, bool expected)
    {
        Assert.Equal(expected, EngineFiles.IsSafeParentDirectoryStatus(mode, owner, expectedOwner));
    }

    [Fact]
    public void CheckParentsForOwnerRejectsStickyWorldWritableGroupWritableAndMismatchedOwnerAndAcceptsSafeChain()
    {
        using var sandbox = new RootTestDirectory();
        var selfUid = DarwinNative.GetEffectiveUid();
        Assert.False(EngineFiles.IsRootProcess());

        // /private/tmp is 01777 (sticky world-writable) and /tmp is a symlink; both must fail in root mode.
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner("/private/tmp/probe.yaml", 0));
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner("/tmp/probe.yaml", 0));

        // Group-writable 0775 parent directory must be rejected non-tautologically even when owned by the current user.
        var groupWritableDir = Path.Combine(sandbox.Path, "group-writable");
        Directory.CreateDirectory(groupWritableDir);
        File.SetUnixFileMode(
            groupWritableDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        Assert.Throws<IOException>(() => EngineFiles.CreatePrivateScratchDirectory(groupWritableDir, "validate-"));
        Assert.Empty(Directory.GetDirectories(groupWritableDir, "validate-*"));
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner(Path.Combine(groupWritableDir, "probe.yaml"), 0));

        // Verify OpenChecked's GroupWrite (0x10) rejection non-tautologically on disk: 0644 is accepted while 0664 is rejected.
        var nonGroupWritableFile = Path.Combine(sandbox.Path, "mode-0644.txt");
        File.WriteAllText(nonGroupWritableFile, "ok");
        File.SetUnixFileMode(
            nonGroupWritableFile,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead |
            UnixFileMode.OtherRead);
        using (var readable = EngineFiles.OpenRegular(nonGroupWritableFile, 64, privateFile: false))
        {
            Assert.Equal(2, readable.Length);
        }

        var groupWritableFile = Path.Combine(sandbox.Path, "mode-0664.txt");
        File.WriteAllText(groupWritableFile, "no");
        File.SetUnixFileMode(
            groupWritableFile,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
            UnixFileMode.OtherRead);
        Assert.Throws<IOException>(() => EngineFiles.OpenRegular(groupWritableFile, 64, privateFile: false));

        // Private 0700 directory owned by test account must be rejected when checking for root owner (mismatched owner).
        var privateDir = Path.Combine(sandbox.Path, "private-parent");
        Directory.CreateDirectory(privateDir, EngineFiles.PrivateDirectory);
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner(Path.Combine(privateDir, "probe.yaml"), 0));

        // Safe root-owned 0755 chains (including 0755 root:admin /Library/Application Support) pass for expectedOwner=0 and fail for mismatched owner.
        EngineFiles.CheckParentsForOwner("/usr/bin/probe.yaml", 0);
        EngineFiles.CheckParentsForOwner("/private/var/empty/probe.yaml", 0);
        EngineFiles.CheckParentsForOwner("/Library/Application Support/probe.yaml", 0);
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner("/usr/bin/probe.yaml", selfUid));
        Assert.Throws<IOException>(() => EngineFiles.CheckParentsForOwner("/Library/Application Support/probe.yaml", selfUid));

        // Prefix validation and safe private scratch creation.
        Assert.Throws<ArgumentException>(() => EngineFiles.CreatePrivateScratchDirectory(privateDir, ""));
        Assert.Throws<ArgumentException>(() => EngineFiles.CreatePrivateScratchDirectory(privateDir, "../escape"));
        Assert.Throws<ArgumentException>(() => EngineFiles.CreatePrivateScratchDirectory(privateDir, "a/b"));
        Assert.Throws<ArgumentException>(() => EngineFiles.CreatePrivateScratchDirectory(privateDir, "bad prefix"));

        var created = EngineFiles.CreatePrivateScratchDirectory(privateDir, "validate-");
        try
        {
            Assert.Equal(privateDir, Path.GetDirectoryName(created));
            Assert.StartsWith(privateDir + "/validate-", created, StringComparison.Ordinal);
            Assert.Equal(EngineFiles.PrivateDirectory, File.GetUnixFileMode(created));
        }
        finally
        {
            if (Directory.Exists(created))
            {
                Directory.Delete(created, recursive: true);
            }
        }
    }

    [Fact]
    public async Task OfflineValidatorWithScratchParentUsesPrivateScratchRejectsUnsafeParentsAndDeletesScratch()
    {
        using var sandbox = new RootTestDirectory();
        var scratchParent = Path.Combine(sandbox.Path, "engine");
        Directory.CreateDirectory(scratchParent, EngineFiles.PrivateDirectory);
        var providersDir = Path.Combine(sandbox.Path, "providers");
        var geodataDir = Path.Combine(sandbox.Path, "geodata");
        Directory.CreateDirectory(providersDir, EngineFiles.PrivateDirectory);
        Directory.CreateDirectory(geodataDir, EngineFiles.PrivateDirectory);
        var configPath = Path.Combine(sandbox.Path, "staged.yaml");
        await File.WriteAllTextAsync(configPath, StrategyTwo);
        File.SetUnixFileMode(configPath, EngineFiles.PrivateFile);

        var okEngine = await CompileStubEngineAsync(sandbox.Path, "stub-ok", scratchParent + "/validate-", exitCode: 0);
        var rejectEngine = await CompileStubEngineAsync(sandbox.Path, "stub-reject", scratchParent + "/validate-", exitCode: 1);

        var physicalTempRoot = Path.TrimEndingDirectorySeparator(
            EngineFiles.PhysicalPath(Path.TrimEndingDirectorySeparator(Path.GetTempPath())));

        // Valid run: stages validate-* directly inside scratchParent (never Path.GetTempPath()) and deletes it.
        var okClock = new ValidationClock(scratchParent, "validate-*");
        var okResult = await new MihomoOfflineValidator(okClock, scratchParent)
            .ValidateAsync(okEngine, configPath, providersDir, geodataDir);
        Assert.True(okResult.IsSuccess, okResult.IsFailure ? okResult.Error.Message : null);
        Assert.True(okClock.Started);
        var okHome = Assert.Single(okClock.CreatedHomes);
        Assert.Equal(scratchParent, Path.GetDirectoryName(okHome));
        Assert.StartsWith(scratchParent + "/validate-", okHome, StringComparison.Ordinal);
        Assert.NotEqual(physicalTempRoot, Path.GetDirectoryName(okHome));
        Assert.False(Directory.Exists(okHome));
        Assert.Empty(Directory.GetDirectories(scratchParent, "validate-*"));

        // Rejected run: still stages validate-* inside scratchParent and deletes it unconditionally.
        var rejectClock = new ValidationClock(scratchParent, "validate-*");
        var rejectResult = await new MihomoOfflineValidator(rejectClock, scratchParent)
            .ValidateAsync(rejectEngine, configPath, providersDir, geodataDir);
        Assert.IsType<ValidationFailedError>(rejectResult.Error);
        Assert.True(rejectClock.Started);
        var rejectHome = Assert.Single(rejectClock.CreatedHomes);
        Assert.Equal(scratchParent, Path.GetDirectoryName(rejectHome));
        Assert.StartsWith(scratchParent + "/validate-", rejectHome, StringComparison.Ordinal);
        Assert.False(Directory.Exists(rejectHome));
        Assert.Empty(Directory.GetDirectories(scratchParent, "validate-*"));

        // Symlinked scratchParentDirectory is refused before creating any validate-* directory.
        var symlinkTarget = Path.Combine(sandbox.Path, "real-parent");
        Directory.CreateDirectory(symlinkTarget, EngineFiles.PrivateDirectory);
        var symlinkParent = Path.Combine(sandbox.Path, "link-parent");
        File.CreateSymbolicLink(symlinkParent, symlinkTarget);
        var linkClock = new ValidationClock(symlinkTarget, "validate-*");
        var linkResult = await new MihomoOfflineValidator(linkClock, symlinkParent)
            .ValidateAsync(okEngine, configPath, providersDir, geodataDir);
        Assert.IsType<UnavailableError>(linkResult.Error);
        Assert.False(linkClock.Started);
        Assert.Empty(Directory.GetDirectories(symlinkTarget, "validate-*"));

        // Non-private (0755) scratchParentDirectory is refused before creating any validate-* directory.
        var publicParent = Path.Combine(sandbox.Path, "public-parent");
        Directory.CreateDirectory(publicParent);
        File.SetUnixFileMode(
            publicParent,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        var publicClock = new ValidationClock(publicParent, "validate-*");
        var publicResult = await new MihomoOfflineValidator(publicClock, publicParent)
            .ValidateAsync(okEngine, configPath, providersDir, geodataDir);
        Assert.IsType<UnavailableError>(publicResult.Error);
        Assert.False(publicClock.Started);
        Assert.Empty(Directory.GetDirectories(publicParent, "validate-*"));
    }

    [Fact]
    public async Task ValidateStagedGeodataOfflineUsesEngineDirAndLeavesZeroScratchOnValidAndRejectedAssets()
    {
        using var sandbox = new RootTestDirectory();
        var rootLayout = new RootLayout(sandbox.Path);
        var rootFiles = sandbox.Files;
        var countryMmdb = BuildMinimalMmdb("GeoLite2-Country");

        var okEngine = await CompileStubEngineAsync(
            sandbox.Path, "geo-stub-ok", rootLayout.EngineDir + "/validate-", exitCode: 0, expectedAssetFileName: "Country.mmdb");
        var rejectEngine = await CompileStubEngineAsync(
            sandbox.Path, "geo-stub-reject", rootLayout.EngineDir + "/validate-", exitCode: 1, expectedAssetFileName: "Country.mmdb");

        var physicalTempRoot = Path.TrimEndingDirectorySeparator(
            EngineFiles.PhysicalPath(Path.TrimEndingDirectorySeparator(Path.GetTempPath())));

        // Valid asset: ensures EngineDir (previously absent), stages geoval-* and validate-* inside EngineDir, cleans both up.
        Assert.False(Directory.Exists(rootLayout.EngineDir));
        var validClock = new ValidationClock(rootLayout.EngineDir, "validate-*");
        using var validRuntime = new MacRootRuntimeServices(rootLayout, rootFiles, validClock, okEngine);
        var validResult = await validRuntime.ValidateStagedGeodataOfflineAsync(
            GeodataKind.CountryMmdb, countryMmdb, CancellationToken.None);
        Assert.True(validResult.IsSuccess, validResult.IsFailure ? validResult.Error.Message : null);
        Assert.Equal(okEngine.Sha256Hex, validResult.Value);
        Assert.True(validClock.Started);
        var validHome = Assert.Single(validClock.CreatedHomes);
        var validGeoval = Assert.Single(validClock.CreatedGeovalDirs);
        Assert.Equal(rootLayout.EngineDir, Path.GetDirectoryName(validHome));
        Assert.Equal(rootLayout.EngineDir, Path.GetDirectoryName(validGeoval));
        Assert.NotEqual(physicalTempRoot, Path.GetDirectoryName(validHome));
        Assert.NotEqual(physicalTempRoot, Path.GetDirectoryName(validGeoval));
        Assert.Contains("country.mmdb", validClock.ObservedGeovalFiles);
        Assert.Contains("probe.yaml", validClock.ObservedGeovalFiles);
        Assert.False(Directory.Exists(validHome));
        Assert.False(Directory.Exists(validGeoval));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "geoval-*"));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "validate-*"));

        // Rejected asset (engine rejects): still uses EngineDir and leaves zero geoval-* or validate-* directories.
        var rejectClock = new ValidationClock(rootLayout.EngineDir, "validate-*");
        using var rejectRuntime = new MacRootRuntimeServices(rootLayout, rootFiles, rejectClock, rejectEngine);
        var rejectResult = await rejectRuntime.ValidateStagedGeodataOfflineAsync(
            GeodataKind.CountryMmdb, countryMmdb, CancellationToken.None);
        Assert.IsType<SecurityViolationError>(rejectResult.Error);
        Assert.True(rejectClock.Started);
        var rejectHome = Assert.Single(rejectClock.CreatedHomes);
        var rejectGeoval = Assert.Single(rejectClock.CreatedGeovalDirs);
        Assert.Equal(rootLayout.EngineDir, Path.GetDirectoryName(rejectHome));
        Assert.Equal(rootLayout.EngineDir, Path.GetDirectoryName(rejectGeoval));
        Assert.False(Directory.Exists(rejectHome));
        Assert.False(Directory.Exists(rejectGeoval));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "geoval-*"));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "validate-*"));

        // Rejected asset (corrupt bytes before engine start): leaves zero geoval-* or validate-* directories.
        var corruptResult = await validRuntime.ValidateStagedGeodataOfflineAsync(
            GeodataKind.GeoSite, "corrupt-not-protobuf"u8.ToArray(), CancellationToken.None);
        Assert.IsType<SecurityViolationError>(corruptResult.Error);
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "geoval-*"));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "validate-*"));

        // ValidateConfigOfflineAsync repairs drifted EngineDir permissions to 0700 and leaves zero validate-* directories.
        File.SetUnixFileMode(
            rootLayout.EngineDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        var cfgEngine = await CompileStubEngineAsync(sandbox.Path, "cfg-stub-ok", rootLayout.EngineDir + "/validate-", exitCode: 0);
        var cfgPath = Path.Combine(sandbox.Path, "offline-cfg.yaml");
        await File.WriteAllTextAsync(cfgPath, StrategyTwo);
        File.SetUnixFileMode(cfgPath, EngineFiles.PrivateFile);
        var cfgClock = new ValidationClock(rootLayout.EngineDir, "validate-*");
        using var cfgRuntime = new MacRootRuntimeServices(rootLayout, rootFiles, cfgClock, cfgEngine);
        var cfgResult = await cfgRuntime.ValidateConfigOfflineAsync(
            cfgEngine, cfgPath, rootLayout.EngineProvidersDir, rootLayout.EngineGeodataDir, CancellationToken.None);
        Assert.True(cfgResult.IsSuccess, cfgResult.IsFailure ? cfgResult.Error.Message : null);
        Assert.Equal(EngineFiles.PrivateDirectory, File.GetUnixFileMode(rootLayout.EngineDir));
        Assert.True(cfgClock.Started);
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "validate-*"));
    }

    [Fact]
    public async Task StartEngineProcessAsyncAbortsPromptlyWhenCancelledDuringPrepareAssetsWithoutSpawningEngine()
    {
        using var sandbox = new RootTestDirectory();
        var rootLayout = new RootLayout(sandbox.Path);
        var rootFiles = sandbox.Files;
        var countryMmdb = BuildMinimalMmdb("GeoLite2-Country");
        var liveSpawnMarker = Path.Combine(sandbox.Path, "live-engine-spawned");
        var slowEngine = await CompileCancellableStubEngineAsync(sandbox.Path, "slow-stub", liveSpawnMarker);

        var revisions = new SwitchBoard.Root.Storage.RevisionStore(rootLayout, rootFiles);
        var clock = TimeProvider.System;
        var cfg = NetworkConfiguration.Create(
            TrafficSettings.Create(TrafficMode.SystemProxy, GuardMode.Off, GuardFaultPolicy.HoldUntilUnseal, TimeSpan.FromSeconds(30), false).Value,
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.Create(false, TunnelStack.System, false, false, true, false, 9000, GuardRoutePolicy.DefaultDnsHijackEndpoints, [], [], true).Value,
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            [], [], [], [],
            [LeafRoutingRule.Create(RuleKind.GeoIp, "CN", ProxyName.Direct).Value, LeafRoutingRule.CreateMatch(ProxyName.Direct).Value],
            clock).Value;
        var snapshot = SwitchBoard.Network.Internal.Configuration.CanonicalConfigJsonCodec.Serialize(cfg);
        var compiled = new MihomoConfigCompiler().Compile(cfg, new Dictionary<SecretReference, string>()).Value;
        var candidate = revisions.CompileCandidate(snapshot, null, compiled.PayloadSha256Hex, previous: null).Value;
        Assert.True(revisions.WriteStaged(1, candidate).IsSuccess);
        revisions.SwapActive(1);
        revisions.SaveOutcome(new SwitchBoard.Root.Storage.RevisionOutcomeRecord(1, 0, 1, "Committed", clock.GetUtcNow()));

        // Install country.mmdb with a stale home copy and stale receipt bound to an old engine digest so PrepareAssetsAsync must invoke offline validation.
        var countryAsset = MihomoGeodataCatalog.Find(GeodataKind.CountryMmdb)!.Value;
        var countryDigest = Convert.ToHexStringLower(SHA256.HashData(countryMmdb));
        var staleReceiptPath = SwitchBoard.Root.Storage.StagedAssetPromoter.VerificationReceiptPath(rootLayout, countryAsset);
        rootFiles.EnsureDirectory(rootLayout.EngineGeodataDir);
        rootFiles.EnsureDirectory(rootLayout.EngineHomeDir);
        rootFiles.PlaceFileAtomically(rootLayout.EngineGeodataDir + "/country.mmdb", countryMmdb);
        rootFiles.PlaceFileAtomically(rootLayout.EngineHomeDir + "/Country.mmdb", countryMmdb);
        SwitchBoard.Root.Storage.StagedAssetPromoter.WriteVerificationReceipt(
            rootLayout, rootFiles, countryAsset, countryDigest, new string('a', 64));
        Assert.True(rootFiles.Exists(staleReceiptPath));

        var enteredValidation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var spyClock = new ValidationClock(rootLayout.EngineDir, "validate-*", () => enteredValidation.TrySetResult());
        using var runtime = new MacRootRuntimeServices(rootLayout, rootFiles, spyClock, slowEngine);
        using var cts = new CancellationTokenSource();

        var startTask = runtime.StartEngineProcessAsync(
            slowEngine, generation: 1, expectedRevision: 1, allowPendingTransition: false, cts.Token).AsTask();

        await enteredValidation.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await startTask.WaitAsync(TimeSpan.FromSeconds(5)));

        Assert.True(spyClock.Started);
        Assert.False(File.Exists(liveSpawnMarker));
        Assert.False(File.Exists(rootLayout.EngineDir + "/launch.yaml"));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "geoval-*"));
        Assert.Empty(Directory.GetDirectories(rootLayout.EngineDir, "validate-*"));
        Assert.False(rootFiles.Exists(staleReceiptPath));
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/Country.mmdb"));
        Assert.True(rootFiles.Exists(rootLayout.EngineGeodataDir + "/country.mmdb"));
    }

    [Fact]
    public async Task InstallProviderAsyncCancelledMidRecheckPurgesStaleHomeAndReceiptWhilePreservingCanonicalSource()
    {
        using var sandbox = new RootTestDirectory();
        var rootLayout = new RootLayout(sandbox.Path);
        var rootFiles = sandbox.Files;
        var promoter = new SwitchBoard.Root.Storage.StagedAssetPromoter(rootLayout, rootFiles);
        var countryMmdb = BuildMinimalMmdb("GeoLite2-Country");
        var countryAsset = MihomoGeodataCatalog.Find(GeodataKind.CountryMmdb)!.Value;
        var countryDigest = Convert.ToHexStringLower(SHA256.HashData(countryMmdb));
        var staleReceiptPath = SwitchBoard.Root.Storage.StagedAssetPromoter.VerificationReceiptPath(rootLayout, countryAsset);
        var oldEngineDigest = new string('a', 64);
        var currentEngineDigest = new string('b', 64);

        rootFiles.EnsureDirectory(rootLayout.EngineGeodataDir);
        rootFiles.EnsureDirectory(rootLayout.EngineHomeDir);
        rootFiles.PlaceFileAtomically(rootLayout.EngineGeodataDir + "/country.mmdb", countryMmdb);
        rootFiles.PlaceFileAtomically(rootLayout.EngineHomeDir + "/Country.mmdb", countryMmdb);
        SwitchBoard.Root.Storage.StagedAssetPromoter.WriteVerificationReceipt(
            rootLayout, rootFiles, countryAsset, countryDigest, oldEngineDigest);
        Assert.True(rootFiles.Exists(staleReceiptPath));

        var ruleProviderBytes = "payload:\n  - \"GEOIP,CN\"\n"u8.ToArray();
        var stagedProviderPath = Path.Combine(sandbox.Path, "staged-geo-cancel.yaml");
        await File.WriteAllBytesAsync(stagedProviderPath, ruleProviderBytes);
        File.SetUnixFileMode(stagedProviderPath, EngineFiles.PrivateFile);

        using var cts = new CancellationTokenSource();
        var verifierInvoked = false;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await promoter.InstallProviderAsync(
                "rule",
                "geo-cancel.yaml",
                stagedProviderPath,
                Convert.ToHexStringLower(SHA256.HashData(ruleProviderBytes)),
                authoritativeActiveRevision: 0,
                offlineVerifyGeodata: (kind, _, token) =>
                {
                    verifierInvoked = true;
                    Assert.Equal(GeodataKind.CountryMmdb, kind);
                    cts.Cancel();
                    token.ThrowIfCancellationRequested();
                    return ValueTask.FromResult<Result<string?>>(currentEngineDigest);
                },
                resolveCurrentEngineDigest: () => Result.Success<string?>(currentEngineDigest),
                ct: cts.Token));

        Assert.True(verifierInvoked);
        Assert.False(rootFiles.Exists(rootLayout.EngineHomeDir + "/Country.mmdb"));
        Assert.False(rootFiles.Exists(staleReceiptPath));
        Assert.True(rootFiles.Exists(rootLayout.EngineGeodataDir + "/country.mmdb"));
        Assert.False(rootFiles.Exists(rootLayout.RuleProvidersDir + "/geo-cancel.yaml"));
    }

    private static async Task<EngineExecutable> CompileCancellableStubEngineAsync(
        string directory,
        string name,
        string liveSpawnMarkerPath)
    {
        var outputPath = Path.Combine(directory, name);
        var escapedMarker = liveSpawnMarkerPath.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        var source = $$"""
            #include <stdio.h>
            #include <string.h>
            #include <unistd.h>

            int main(int argc, char **argv)
            {
                for (int i = 1; i < argc; ++i)
                {
                    if (strcmp(argv[i], "-t") == 0)
                    {
                        sleep(30);
                        return 0;
                    }
                }

                FILE *marker = fopen("{{escapedMarker}}", "wb");
                if (marker)
                {
                    fputs("spawned", marker);
                    fclose(marker);
                }

                return 0;
            }
            """;

        var start = new ProcessStartInfo("/usr/bin/clang")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add("-x");
        start.ArgumentList.Add("c");
        start.ArgumentList.Add("-");
        start.ArgumentList.Add("-o");
        start.ArgumentList.Add(outputPath);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start /usr/bin/clang.");
        await process.StandardInput.WriteAsync(source);
        process.StandardInput.Close();
        var stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, $"clang failed (exit {process.ExitCode}): {stderr}");

        File.SetUnixFileMode(outputPath, EngineFiles.PrivateDirectory);
        var bytes = await File.ReadAllBytesAsync(outputPath);
        return new EngineExecutable(outputPath, Convert.ToHexStringLower(SHA256.HashData(bytes)), bytes.Length);
    }

    private static byte[] BuildMinimalMmdb(string dbType)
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
        WriteStr(dbType);
        return ms.ToArray();
    }

    private static async Task<EngineExecutable> CompileStubEngineAsync(
        string directory,
        string name,
        string expectedHomePrefix,
        int exitCode,
        string? expectedAssetFileName = null)
    {
        var outputPath = Path.Combine(directory, name);
        var escapedPrefix = expectedHomePrefix.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        var escapedAsset = (expectedAssetFileName ?? string.Empty).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        var source = $$"""
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>

            int main(int argc, char **argv)
            {
                if (argc != 6 || strcmp(argv[1], "-d") != 0 || strcmp(argv[3], "-t") != 0 || strcmp(argv[4], "-f") != 0)
                {
                    return 2;
                }

                const char *home = getenv("HOME");
                if (!home || strcmp(home, argv[2]) != 0)
                {
                    return 3;
                }

                const char *prefix = "{{escapedPrefix}}";
                if (strncmp(home, prefix, strlen(prefix)) != 0)
                {
                    return 4;
                }

                FILE *cfg = fopen(argv[5], "rb");
                if (!cfg)
                {
                    return 5;
                }
                fclose(cfg);

                const char *expectedAsset = "{{escapedAsset}}";
                if (expectedAsset[0] != '\0')
                {
                    char assetPath[4096];
                    snprintf(assetPath, sizeof(assetPath), "%s/%s", home, expectedAsset);
                    FILE *asset = fopen(assetPath, "rb");
                    if (!asset)
                    {
                        return 6;
                    }
                    fclose(asset);
                }

                char cachePath[4096];
                snprintf(cachePath, sizeof(cachePath), "%s/cache.db", home);
                FILE *cache = fopen(cachePath, "wb");
                if (!cache)
                {
                    return 7;
                }
                fputs("synthetic", cache);
                fclose(cache);

                return {{exitCode}};
            }
            """;

        var start = new ProcessStartInfo("/usr/bin/clang")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add("-x");
        start.ArgumentList.Add("c");
        start.ArgumentList.Add("-");
        start.ArgumentList.Add("-o");
        start.ArgumentList.Add(outputPath);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start /usr/bin/clang.");
        await process.StandardInput.WriteAsync(source);
        process.StandardInput.Close();
        var stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, $"clang failed (exit {process.ExitCode}): {stderr}");

        File.SetUnixFileMode(outputPath, EngineFiles.PrivateDirectory);
        var bytes = await File.ReadAllBytesAsync(outputPath);
        return new EngineExecutable(outputPath, Convert.ToHexStringLower(SHA256.HashData(bytes)), bytes.Length);
    }

    // The validator arms its deadline after staging and immediately before Process.Start.
    // Observe its temporary home at that point, while even a fast validation still owns it.
    private sealed class ValidationClock : TimeProvider
    {
        private readonly string _directory;
        private readonly string _pattern;
        private readonly Action? _onCreateTimer;
        private readonly string[] _before;
        private readonly string[] _geovalBefore;

        public ValidationClock(string? directory = null, string pattern = "switchboard-validation-*", Action? onCreateTimer = null)
        {
            _directory = directory ?? Path.GetTempPath();
            _pattern = pattern;
            _onCreateTimer = onCreateTimer;
            _before = Existing(_directory, _pattern);
            _geovalBefore = Existing(_directory, "geoval-*");
        }

        public bool Started { get; private set; }
        public string[] CreatedHomes { get; private set; } = [];
        public string[] CreatedGeovalDirs { get; private set; } = [];
        public string[] ObservedGeovalFiles { get; private set; } = [];

        private static string[] Existing(string directory, string pattern) =>
            Directory.Exists(directory) ? Directory.GetDirectories(directory, pattern) : [];

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Started = true;
            CreatedHomes = Existing(_directory, _pattern).Except(_before).ToArray();
            CreatedGeovalDirs = Existing(_directory, "geoval-*").Except(_geovalBefore).ToArray();
            ObservedGeovalFiles = CreatedGeovalDirs
                .SelectMany(static dir => Directory.GetFiles(dir).Select(Path.GetFileName))
                .Where(static name => name is not null)
                .Select(static name => name!)
                .ToArray();
            _onCreateTimer?.Invoke();
            return base.CreateTimer(callback, state, dueTime, period);
        }
    }
}
