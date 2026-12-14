using System.Buffers.Binary;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Transport;

namespace SwitchBoard.Architecture.Tests;

public sealed class IpcFramingAndAllowlistTests
{
    [Fact]
    public void SocketPolicies_MatchBoundedSpecification()
    {
        Assert.Equal(1_048_576, IpcSocketPolicy.MaxFrameBytes(IpcSocketKind.RootDaemon));
        Assert.Equal(1_048_576, IpcSocketPolicy.MaxFrameBytes(IpcSocketKind.DaemonControl));
        Assert.Equal(4_096, IpcSocketPolicy.MaxFrameBytes(IpcSocketKind.RootLocal));

        Assert.Equal(16, IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.RootDaemon));
        Assert.Equal(8, IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.RootLocal));
        Assert.Equal(32, IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.DaemonControl));

        Assert.Equal(TimeSpan.FromSeconds(5), IpcSocketPolicy.DeadlineFor(IpcCommandKind.GuardUnseal));
        Assert.Equal(TimeSpan.FromSeconds(60), IpcSocketPolicy.DeadlineFor(IpcCommandKind.ConfigSubmitRevision));
        Assert.Equal(TimeSpan.FromSeconds(60), IpcSocketPolicy.DeadlineFor(IpcCommandKind.ConfigApply));
    }

    [Fact]
    public void CommandEnum_ContainsZeroPfCommands()
    {
        var names = Enum.GetNames<IpcCommandKind>();
        Assert.DoesNotContain(names, static name => name.Contains("pf", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RootLocalSocket_AllowsStrictlySixOperatorCommands()
    {
        IpcCommandKind[] expectedAllowed =
        [
            IpcCommandKind.RootGetStatus,
            IpcCommandKind.GuardUnseal,
            IpcCommandKind.EngineRestart,
            IpcCommandKind.EngineStop,
            IpcCommandKind.ConfigRollback,
            IpcCommandKind.AnchorApproveBaselineDigest,
        ];

        var actual = IpcSocketPolicy.AllowedCommands(IpcSocketKind.RootLocal);
        Assert.Equal(6, actual.Count);
        foreach (var cmd in expectedAllowed)
        {
            Assert.True(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootLocal, cmd));
        }

        foreach (var cmd in Enum.GetValues<IpcCommandKind>())
        {
            if (!expectedAllowed.Contains(cmd))
            {
                Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootLocal, cmd));
            }
        }
    }

    [Fact]
    public void AnchorApproveBaselineDigest_AllowedOnlyOnRootLocalSocket()
    {
        Assert.True(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootLocal, IpcCommandKind.AnchorApproveBaselineDigest));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootDaemon, IpcCommandKind.AnchorApproveBaselineDigest));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.DaemonControl, IpcCommandKind.AnchorApproveBaselineDigest));

        var req = new IpcRequestFrame(
            IpcSocketPolicy.ProtocolVersion,
            IpcCommandKind.AnchorApproveBaselineDigest,
            "req-anchor-approve",
            "{\"digest\":\"0000000000000000000000000000000000000000000000000000000000000000\"}");
        var encodedLocal = IpcFraming.EncodeRequest(req, IpcSocketKind.RootLocal);
        Assert.True(encodedLocal.IsSuccess);
        Assert.True(IpcFraming.DecodeRequest(encodedLocal.Value, IpcSocketKind.RootLocal).IsSuccess);

        var decodedDaemon = IpcFraming.DecodeRequest(encodedLocal.Value, IpcSocketKind.RootDaemon);
        Assert.True(decodedDaemon.IsFailure);
        Assert.Equal(ErrorCode.Forbidden, decodedDaemon.Error.Code);

        var decodedControl = IpcFraming.DecodeRequest(encodedLocal.Value, IpcSocketKind.DaemonControl);
        Assert.True(decodedControl.IsFailure);
        Assert.Equal(ErrorCode.Forbidden, decodedControl.Error.Code);
    }

    [Theory]
    [InlineData(IpcCommandKind.GuardSetConfig)]
    [InlineData(IpcCommandKind.SystemProxyApply)]
    public void RemovedOutOfBandGuardAndSystemProxyMutatorsAreForbiddenOnEverySocket(IpcCommandKind command)
    {
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootDaemon, command));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootLocal, command));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.DaemonControl, command));
    }

    [Theory]
    [InlineData(IpcCommandKind.AnchorAdvanceAuditTip)]
    [InlineData(IpcCommandKind.ProviderInstallStaged)]
    [InlineData(IpcCommandKind.EngineControllerGetVersion)]
    [InlineData(IpcCommandKind.EngineControllerListProxies)]
    [InlineData(IpcCommandKind.EngineControllerSelectProxy)]
    [InlineData(IpcCommandKind.EngineControllerTestDelay)]
    public void RootDaemonExclusiveCommands_AllowedOnlyOnRootDaemonSocket(IpcCommandKind command)
    {
        Assert.True(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootDaemon, command));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.RootLocal, command));
        Assert.False(IpcSocketPolicy.IsAllowed(IpcSocketKind.DaemonControl, command));
    }

    [Fact]
    public void EncodeAndDecodeRequest_RoundTripsValidFrame()
    {
        var req = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, IpcCommandKind.GuardUnseal, "req-001", "{\"reason\":\"test\"}");
        var encoded = IpcFraming.EncodeRequest(req, IpcSocketKind.RootLocal);
        Assert.True(encoded.IsSuccess);

        var decoded = IpcFraming.DecodeRequest(encoded.Value, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsSuccess);
        Assert.Equal(req, decoded.Value);
    }

    [Fact]
    public void EncodeAndDecodeResponse_RoundTripsSuccessAndFailure()
    {
        var okResp = new IpcResponseFrame(IpcSocketPolicy.ProtocolVersion, "req-001", true, "{\"ok\":true}");
        var encodedOk = IpcFraming.EncodeResponse(okResp, IpcSocketKind.DaemonControl);
        Assert.True(encodedOk.IsSuccess);
        var decodedOk = IpcFraming.DecodeResponse(encodedOk.Value, IpcSocketKind.DaemonControl);
        Assert.True(decodedOk.IsSuccess);
        Assert.Equal(okResp, decodedOk.Value);

        var errDto = IpcErrorDto.FromError(new ForbiddenError("Denied"));
        var errResp = new IpcResponseFrame(IpcSocketPolicy.ProtocolVersion, "req-002", false, Error: errDto);
        var encodedErr = IpcFraming.EncodeResponse(errResp, IpcSocketKind.RootDaemon);
        Assert.True(encodedErr.IsSuccess);
        var decodedErr = IpcFraming.DecodeResponse(encodedErr.Value, IpcSocketKind.RootDaemon);
        Assert.True(decodedErr.IsSuccess);
        Assert.Equal(errResp, decodedErr.Value);
        Assert.NotNull(decodedErr.Value.Error);
        var roundTrippedError = Assert.IsType<ForbiddenError>(decodedErr.Value.Error.ToError());
        Assert.Equal("Denied", roundTrippedError.Message);
    }

    [Fact]
    public void DecodeRequest_RefusesDisallowedCommandOnLocalSocket()
    {
        var json = "{\"protocolVersion\":1,\"command\":10,\"requestId\":\"req-1\"}";
        var framed = FramePayload(Encoding.UTF8.GetBytes(json));

        var decoded = IpcFraming.DecodeRequest(framed, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.Forbidden, decoded.Error.Code);
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(4_097u)]
    [InlineData(1_048_577u)]
    public void ReadPayloadLength_RejectsZeroAndOversizedHeaders(uint headerLength)
    {
        Span<byte> header = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, headerLength);

        var result = IpcFraming.ReadPayloadLength(header, IpcSocketKind.RootLocal);
        Assert.True(result.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, result.Error.Code);
    }

    [Fact]
    public void DecodeRequest_RejectsWrongProtocolVersion()
    {
        var json = "{\"protocolVersion\":2,\"command\":13,\"requestId\":\"req-1\"}";
        var framed = FramePayload(Encoding.UTF8.GetBytes(json));

        var decoded = IpcFraming.DecodeRequest(framed, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Fact]
    public void DecodeRequest_RejectsDuplicateJsonProperties()
    {
        var json = "{\"protocolVersion\":1,\"command\":13,\"command\":2,\"requestId\":\"req-1\"}";
        var framed = FramePayload(Encoding.UTF8.GetBytes(json));

        var decoded = IpcFraming.DecodeRequest(framed, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Fact]
    public void DecodeRequest_RejectsInvalidUtf8Bytes()
    {
        byte[] invalidUtf8 = [.. Encoding.UTF8.GetBytes("{\"protocolVersion\":1,\"command\":13,\"requestId\":\""), 0xFF, 0xFE, .. Encoding.UTF8.GetBytes("\"}")];
        var framed = FramePayload(invalidUtf8);

        var decoded = IpcFraming.DecodeRequest(framed, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Fact]
    public void DecodeRequest_RejectsTrailingBytesAfterPayload()
    {
        var req = new IpcRequestFrame(1, IpcCommandKind.RootGetStatus, "req-trailing");
        var valid = IpcFraming.EncodeRequest(req, IpcSocketKind.RootLocal).Value;
        byte[] withTrailing = [.. valid, (byte)' '];

        var decoded = IpcFraming.DecodeRequest(withTrailing, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Theory]
    [InlineData("{\"\\uD800\":1}")]
    [InlineData("{\"\\uDC00\":1}")]
    [InlineData("{\"protocolVersion\":1,\"command\":13,\"requestId\":\"\\uD800\"}")]
    [InlineData("{\"protocolVersion\":1,\"command\":13,\"requestId\":\"req-1\",\"payloadJson\":\"{\\\"a\\\":\\\"\\uD800\\\"}\"}")]
    public void DecodeRequest_RejectsEscapedUnpairedSurrogatesWithoutThrowing(string json)
    {
        var framed = FramePayload(Encoding.UTF8.GetBytes(json));

        var decoded = IpcFraming.DecodeRequest(framed, IpcSocketKind.RootLocal);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Theory]
    [InlineData("{\"\\uD800\":1}")]
    [InlineData("{\"protocolVersion\":1,\"requestId\":\"\\uD800\",\"ok\":true}")]
    [InlineData("{\"protocolVersion\":1,\"requestId\":\"req-1\",\"ok\":true,\"payloadJson\":\"\\uDC00\"}")]
    public void DecodeResponse_RejectsEscapedUnpairedSurrogatesWithoutThrowing(string json)
    {
        var framed = FramePayload(Encoding.UTF8.GetBytes(json));

        var decoded = IpcFraming.DecodeResponse(framed, IpcSocketKind.RootDaemon);
        Assert.True(decoded.IsFailure);
        Assert.Equal(ErrorCode.ProtocolViolation, decoded.Error.Code);
    }

    [Fact]
    public void HeavyAssetAndRollbackCommandsReceiveExtendedDeadlines()
    {
        Assert.Equal(IpcSocketPolicy.ConfigApplyDeadline, IpcSocketPolicy.DeadlineFor(IpcCommandKind.ConfigRollback));
        Assert.Equal(IpcSocketPolicy.AssetIoDeadline, IpcSocketPolicy.DeadlineFor(IpcCommandKind.GeodataInstallStaged));
        Assert.Equal(IpcSocketPolicy.AssetIoDeadline, IpcSocketPolicy.DeadlineFor(IpcCommandKind.ProviderInstallStaged));
    }

    private static byte[] FramePayload(byte[] payload)
    {
        var framed = new byte[4 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, 4), (uint)payload.Length);
        payload.CopyTo(framed.AsSpan(4));
        return framed;
    }
}
