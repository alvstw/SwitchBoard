using System.Reflection;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;
using static SwitchBoard.Transport.IpcSocketKind;

namespace SwitchBoard.Cli.Tests;

public sealed class SwitchBoardCliAppTests
{
    private const string ControlPath = "/Library/Application Support/SwitchBoard/run/daemon/control.sock";
    private const string LocalPath = "/Library/Application Support/SwitchBoard/run/root-local/local.sock";
    private const string Warning = "Store it now: it is not shown again.";
    private const string BadPayload = "ProtocolViolation: Invalid IPC response payload.";
    private const string Id = "019aa718-d000-7000-8000-000000000123";
    private static readonly string Seen = new('a', 64);
    private static readonly string Anchor = new('b', 64);
    private static readonly TestClock Clock = new();

    [Fact]
    public async Task HelpAndVersionAreAvailableWithoutIpc()
    {
        var stub = new Stub();
        var help = (await stub.RunAsync("--help")).Success();
        Assert.StartsWith("switchboard [--sandbox-root DIR] [--json] COMMAND\n", help);
        Assert.Contains("  root status\n", help);
        Assert.Contains("  platform token issue LABEL --permission Observe|Operate|Administer", help);

        var scoped = (await stub.RunAsync("machine", "tampering", "-h")).Success();
        Assert.Contains("  machine tampering approve [--seen-digest HEX]\n", scoped);
        Assert.DoesNotContain("root status", scoped);

        var version = typeof(SwitchBoardCliApp).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
        Assert.NotNull(version);
        Assert.Equal(version.InformationalVersion + "\n", (await stub.RunAsync("--version")).Success());
        Assert.Empty(stub.Calls);
    }

    [Theory]
    [InlineData("", "Expected a command. Run switchboard --help.")]
    [InlineData("unsupported", "Expected a command. Run switchboard --help.")]
    [InlineData("platform token revoke", "Usage: switchboard platform token revoke ID")]
    [InlineData("platform token revoke bad-id", "Provide a token UUID.")]
    [InlineData("platform token issue ops", "Use --permission Observe, Operate or Administer.")]
    [InlineData("platform token issue ops --permission 2", "Use --permission Observe, Operate or Administer.")]
    [InlineData("platform preferences set", "Provide --timezone with Local, UTC, or an IANA timezone.")]
    [InlineData("platform preferences set --timezone", "Provide a value for --timezone.")]
    [InlineData("machine tampering approve", "Provide --seen-digest with 64 hexadecimal characters.")]
    [InlineData("ui --port", "Provide a value for --port.")]
    [InlineData("ui --port 65536", "Use --port 1..65535.")]
    [InlineData("--sandbox-root / status", "Choose a sandbox directory other than /.")]
    [InlineData("--json status --json", "Specify --json once.")]
    public async Task UsageErrorsStopBeforeIpc(string command, string message)
    {
        var stub = new Stub();
        var result = await stub.RunAsync(command.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        result.AssertFailure(2, message);
        Assert.Empty(stub.Calls);
    }

    [Fact]
    public async Task StatusPrintsOneLineOrTheOriginalJsonAndResolvesTheSandbox()
    {
        const string status = """
            {"enginePhase":"Running","revisionPhase":"Committed","guardPhase":"Open","activeRevision":7,"previousGoodRevision":5,"enginePid":123,"droppedPacketCount":0,"engineGeneration":2,"faultKind":"None","healthPhase":"Healthy","recoveryMode":"Watch","recoveryPhase":"Watching","circuitTripped":true,"trafficMode":null,"guardMode":null,"supervisorReachable":true,"engineVersion":null}
            """;
        var stub = new Stub(status);
        var result = await stub.RunAsync("--sandbox-root", "fixture/inner/../", "status");
        Assert.Equal("Engine Running  active revision 7  guard Open  health Healthy  recovery Watch Watching  circuit tripped\n",
            result.Success());
        var call = Assert.Single(stub.Calls);
        Assert.Equal(DaemonControl, call.Socket);
        Assert.Equal(Path.GetFullPath("fixture") + ControlPath, call.Path);
        Assert.Equal(EngineGetStatus, call.Request.Command);
        Assert.Equal("{}", call.Request.PayloadJson);

        var json = await stub.RunAsync("--json", "network", "engine", "status");
        Assert.Equal(status + "\n", json.Success());
        Assert.Equal(ControlPath, stub.Calls[1].Path);
    }

    [Fact]
    public async Task GlobalRoutingCommandsDispatchExpectedIpcRequests()
    {
        const string payload = """{"routingMode":"Global","configuredTarget":"Work"}""";
        var stub = new Stub(payload);
        var show = await stub.RunAsync("--json", "network", "routing", "global", "show");
        Assert.Equal(payload + "\n", show.Success());
        Assert.Equal(DaemonControl, stub.Calls[0].Socket);
        Assert.Equal(RoutingGetGlobal, stub.Calls[0].Request.Command);
        Assert.Equal("{}", stub.Calls[0].Request.PayloadJson);

        var select = await stub.RunAsync("--json", "network", "routing", "global", "select", "Work");
        Assert.Equal(payload + "\n", select.Success());
        Assert.Equal(DaemonControl, stub.Calls[1].Socket);
        Assert.Equal(RoutingSelectGlobal, stub.Calls[1].Request.Command);
        Assert.Equal("""{"target":"Work"}""", stub.Calls[1].Request.PayloadJson);
    }

    [Fact]
    public async Task PlainOutputFormatsObjectsAndAcknowledgementsWhileJsonPreservesThePayload()
    {
        var ack = new Stub("{}");
        Assert.Equal("OK\n", (await ack.RunAsync("network", "engine", "stop")).Success());
        Assert.Equal("{}\n", (await ack.RunAsync("network", "engine", "stop", "--json")).Success());

        const string payload = """{"activeRevision":9}""";
        var stub = new Stub(payload);
        Assert.Equal("{\n  \"activeRevision\": 9\n}\n", (await stub.RunAsync("root", "status")).Success());
        Assert.Equal(payload + "\n", (await stub.RunAsync("root", "status", "--json")).Success());
        Assert.All(stub.Calls, call =>
        {
            Assert.Equal(RootLocal, call.Socket);
            Assert.Equal(LocalPath, call.Path);
            Assert.Equal(RootGetStatus, call.Request.Command);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OneTimeSecretIsWrittenOnceAndTheWarningStaysOutsideJson(bool json)
    {
        const string secret = "sb_fixture_only";
        var payload = TokenPayload("ops", secret);
        var stub = new Stub(payload);
        var issued = await stub.RunAsync(IssueArgs(json));
        Assert.Equal(0, issued.ExitCode);
        Assert.Equal(json ? Warning + "\n" : "", issued.Error);
        Assert.Equal(json ? payload + "\n" :
            $"{Id}  ops  Operate  created 2026-12-01T00:00:00.0000000+00:00  expires never\n{secret}\n{Warning}\n",
            issued.Output);
        var call = Assert.Single(stub.Calls);
        Assert.Equal(AccessTokenIssue, call.Request.Command);
        Assert.Equal(DaemonControl, call.Socket);
        Assert.Equal("""{"label":"ops","permission":"Operate"}""", call.Request.PayloadJson);
    }

    [Theory]
    [InlineData("ops\nbad", "fixture")]
    [InlineData("ops\u001b", "fixture")]
    [InlineData("ops", "fixture\rsecond")]
    [InlineData("ops", "fixture\u0000")]
    [InlineData("ops", "fixture\u2028second")]
    public async Task UnsafeTokenFieldsAreRejectedBeforeWritingAnything(string label, string secret)
    {
        var stub = new Stub(TokenPayload(label, secret));
        (await stub.RunAsync(IssueArgs(false))).AssertFailure(1, BadPayload);
        (await stub.RunAsync(IssueArgs(true))).AssertFailure(1, BadPayload);
    }

    [Fact]
    public async Task NoOpenWritesTheNonceOnlyInTheFragment()
    {
        var stub = new Stub(LoginPayload("aZ_09-token"));
        var result = await stub.RunAsync("ui", "--no-open", "--port", "8123");
        Assert.Equal("https://switchboard.localhost:8123/#nonce=aZ_09-token\n", result.Success());
        var call = Assert.Single(stub.Calls);
        Assert.Equal(UiIssueLoginNonce, call.Request.Command);
        Assert.Equal("{}", call.Request.PayloadJson);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a&b")]
    [InlineData("bad/nonce")]
    [InlineData("token\nnext")]
    [InlineData("nönce")]
    public async Task InvalidNonceNeverReachesOutput(string nonce)
    {
        var stub = new Stub(LoginPayload(nonce));
        (await stub.RunAsync("ui", "--no-open")).AssertFailure(1, BadPayload);
        (await stub.RunAsync("ui", "--no-open", "--json")).AssertFailure(1, BadPayload);
    }

    [Theory]
    [InlineData(ErrorCode.EngineError)]
    [InlineData(ErrorCode.Internal)]
    public async Task PrivateFailureTextNeverReachesEitherStream(ErrorCode code)
    {
        var stub = new Stub(error: new(code, "fixture private message", "fixture private detail"));
        (await stub.RunAsync("status")).AssertFailure(1, $"{code}: Request failed.");
        (await stub.RunAsync("status", "--json")).AssertFailure(1, $"{code}: Request failed.");
    }

    [Fact]
    public async Task UnreachableSocketNamesTheEndpointAndSuggestsIndependentRecoveryForDaemonFailure()
    {
        var stub = new Stub { Unreachable = true };
        (await stub.RunAsync("status")).AssertFailure(1,
            $"SwitchBoard daemon is not reachable at {ControlPath}. For emergency guard recovery run: switchboard unseal");
        (await stub.RunAsync("root", "status")).AssertFailure(1,
            $"SwitchBoard root supervisor is not reachable at {LocalPath}.");
    }

    [Theory]
    [InlineData("import")]
    [InlineData("validate")]
    [InlineData("apply")]
    public async Task ConfigBelowTheFileLimitIsRefusedBeforeSendWhenTheEncodedFrameExceedsOneMiB(string action)
    {
        using var directory = new CliDirectory();
        var path = Path.Combine(directory.Root, "fixture.txt");
        // Newlines double in the inner JSON, then occupy three bytes each in the request envelope.
        const int limit = IpcSocketPolicy.DaemonControlMaxFrameBytes;
        Assert.Equal(1024 * 1024, limit);
        File.WriteAllText(path, new string('\n', limit / 3 + 1));
        var stub = new Stub();
        (await stub.RunAsync("network", "config", action, path)).AssertFailure(1,
            "Encoded configuration exceeds the 1 MiB control.sock frame limit.");
        Assert.Empty(stub.Calls);
    }

    [Fact]
    public async Task ConfigInputRefusesLinksAtTheLeafAndAlongThePathAndRefusesDirectories()
    {
        using var directory = new CliDirectory();
        var folder = Directory.CreateDirectory(Path.Combine(directory.Root, "source")).FullName;
        var file = Path.Combine(folder, "fixture.yaml");
        File.WriteAllText(file, "mode: rule\n");
        var leaf = File.CreateSymbolicLink(Path.Combine(directory.Root, "leaf"), file);
        var link = Directory.CreateSymbolicLink(Path.Combine(directory.Root, "link"), folder);
        var stub = new Stub();
        const string symlink = "Cannot open configuration file. Use a readable file without symlinks.";
        (await stub.RunAsync("network", "config", "import", leaf.FullName)).AssertFailure(2, symlink);
        (await stub.RunAsync("network", "config", "import", Path.Combine(link.FullName, "fixture.yaml")))
            .AssertFailure(2, symlink);
        (await stub.RunAsync("network", "config", "import", folder))
            .AssertFailure(2, "Configuration input must be a regular file.");
        Assert.Empty(stub.Calls);
    }

    [Theory]
    [InlineData('c', 'b')]
    [InlineData('a', 'b')]
    [InlineData('a', 'g')]
    [InlineData('a', 'B')]
    public async Task ApprovalNeverContactsRootForDifferentInventoryOrMismatchedAnchor(char observed, char anchor)
    {
        var stub = new Stub(Prepared(new string(observed, 64), new string(anchor, 64)));
        var result = await stub.RunAsync("machine", "tampering", "approve", "--seen-digest", Seen);
        result.AssertFailure(1, "ProtocolViolation: Invalid baseline approval. Run switchboard machine tampering scan.");
        var call = Assert.Single(stub.Calls);
        Assert.Equal(DaemonControl, call.Socket);
        Assert.Equal(MachineTamperingApprove, call.Request.Command);
    }

    [Fact]
    public async Task RootRefusalLeavesThePinUnconfirmedAndOnlyTheVerifiedSeenDigestIsForwarded()
    {
        var stub = new Stub(Prepared(Seen, Seen)) { PinError = new(ErrorCode.Forbidden, "Denied.") };
        var result = await stub.RunAsync("--sandbox-root", "/private/tmp/fixture/", "machine", "tampering",
            "approve", "--seen-digest", Seen, "--json");
        result.AssertFailure(1, "Forbidden: Denied.\nPin unconfirmed. Run switchboard machine tampering show.");
        Assert.Collection(stub.Calls, prepare =>
        {
            Assert.Equal(DaemonControl, prepare.Socket);
            Assert.Equal("/private/tmp/fixture" + ControlPath, prepare.Path);
            Assert.Equal(MachineTamperingApprove, prepare.Request.Command);
            Assert.Equal($$"""{"seenDigest":"{{Seen}}"}""", prepare.Request.PayloadJson);
        }, pin =>
        {
            Assert.Equal(RootLocal, pin.Socket);
            Assert.Equal("/private/tmp/fixture" + LocalPath, pin.Path);
            Assert.Equal(AnchorApproveBaselineDigest, pin.Request.Command);
            Assert.Equal($$"""{"digestSha256Hex":"{{Seen}}"}""", pin.Request.PayloadJson);
        });
        Assert.NotEqual(stub.Calls[0].Request.RequestId, stub.Calls[1].Request.RequestId);
    }

    private static string[] IssueArgs(bool json) =>
        ["platform", "token", "issue", "ops", "--permission", "Operate", .. json ? new[] { "--json" } : Array.Empty<string>()];

    private static string TokenPayload(string label, string secret) =>
        HttpProjection.Json(new IssuedAccessTokenDto(new AccessTokenDto(Guid.Parse(Id), label, AccessPermission.Operate,
            Clock.GetUtcNow(), null, null), secret));

    private static string LoginPayload(string nonce) =>
        HttpProjection.Json(new IssuedLoginNonceDto(nonce, Clock.GetUtcNow().AddMinutes(1)));

    private static string Prepared(string observed, string anchor) => $$"""
        {"baselineId":"{{Id}}","observedInventoryDigest":"{{observed}}","computedAnchorDigest":"{{anchor}}","approvedSetCount":1,"approvedAtUtc":"2026-12-01T00:00:00Z"}
        """;

    private sealed class Stub(string? payload = null, IpcErrorDto? error = null) : IIpcTransport
    {
        public List<(IpcSocketKind Socket, string Path, IpcRequestFrame Request)> Calls { get; } = [];
        public bool Unreachable { get; init; }
        public IpcErrorDto? PinError { get; init; }

        public Task<CliResult> RunAsync(params string[] args) => CliResult.RunAsync(new(this, Clock), args);

        public Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
            IpcRequestFrame request, CancellationToken ct = default)
        {
            Calls.Add((socket, socketPath, request));
            if (Unreachable) throw new IOException("fixture transport details");
            var failure = request.Command == AnchorApproveBaselineDigest ? PinError : error;
            return Task.FromResult<Result<IpcResponseFrame>>(new IpcResponseFrame(request.ProtocolVersion,
                request.RequestId, failure is null, failure is null ? payload : null, failure));
        }
    }
}
