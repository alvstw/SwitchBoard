using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;

namespace SwitchBoard.Root.Tests;

public sealed class MihomoControlTests : IDisposable
{
    private const string Version = """{"version":"v1.19.34","meta":true}""";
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
        Assert.Equal("v1.19.34", version.Value);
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
            Assert.Equal("v1.19.34", version.Value);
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
