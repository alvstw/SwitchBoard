using System.Net.Sockets;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli;

public sealed class SwitchBoardCliApp(IIpcTransport? transport = null, TimeProvider? clock = null)
{
    private sealed record Refusal(ErrorCode Kind, string Reason) : Error(Kind, $"{Kind}: {Reason}");

    private readonly IIpcTransport _transport = transport ?? new UnixSocketIpcClient();
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly UserKeychainTrustOperations? _caTrust;

    internal SwitchBoardCliApp(IIpcTransport? transport, TimeProvider? clock, UserKeychainTrustOperations caTrust)
        : this(transport, clock) => _caTrust = caTrust;

    public async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken ct = default)
    {
        int Fail(string message, int code = 1)
        {
            stderr.WriteLine(message);
            return code;
        }

        try
        {
            var parsed = CliArguments.Parse(args);
            if (parsed.TryGetError(out var usage)) return Fail(usage.Message, 2);
            var input = parsed.Value;
            if (input.Help is { } help)
            {
                stdout.WriteLine(help);
                return 0;
            }

            ct.ThrowIfCancellationRequested();
            if (input.TrustAction is { } action)
            {
                var trust = _caTrust ?? UserKeychainTrustOperations.ForCurrentUser();
                var result = await trust.ApplyAsync(action, input.SandboxRoot, _clock, ct);
                if (result.TryGetError(out var error)) return Fail(error.Message);
                stdout.WriteLine(CliOutput.TrustResult(result.Value, input.Json));
                return 0;
            }

            var payload = input.Payload(_clock);
            if (payload.TryGetError(out var invalid)) return Fail(invalid.Message, 2);
            var response = await SendAsync(input.SandboxRoot, input.Socket, input.Kind, payload.Value, ct);
            if (response.TryGetError(out var failure)) return Fail(failure.Message);

            if (input.Kind == IpcCommandKind.MachineTamperingApprove)
            {
                // SECURITY INVARIANT: INV-ROOT-ANCHORS. The anchor digest is deterministic over the exact
                // inspected inventory content, so Daemon cannot trick the CLI into pinning a forged digest.
                // A prepared baseline is never reported as pinned until Root acknowledges it.
                var json = CliJsonContext.Default;
                var prepared = JsonSerializer.Deserialize(response.Value, json.PreparedBaselineApprovalDto);
                if (prepared is null || prepared.BaselineId == Guid.Empty ||
                    prepared.ObservedInventoryDigest != input.SeenDigest ||
                    prepared.ComputedAnchorDigest != input.SeenDigest ||
                    !CliArguments.IsDigest(input.SeenDigest) ||
                    input.SeenDigest.Any(char.IsAsciiLetterUpper))
                    return Fail("ProtocolViolation: Invalid baseline approval. Run switchboard machine tampering scan.");

                var anchor = JsonSerializer.Serialize(new AnchorRequest(input.SeenDigest), json.AnchorRequest);
                var pinned = await SendAsync(input.SandboxRoot, IpcSocketKind.RootLocal,
                    IpcCommandKind.AnchorApproveBaselineDigest, anchor, ct);
                if (pinned.TryGetError(out var pinError))
                    return Fail($"{pinError.Message}\nPin unconfirmed. Run switchboard machine tampering show.");
                if (JsonSerializer.Deserialize(pinned.Value, json.JsonElement) is not { ValueKind: JsonValueKind.Object } ack ||
                    ack.EnumerateObject().Any())
                    return Fail("ProtocolViolation: Unexpected baseline acknowledgement. Check switchboard machine tampering show.");
                stdout.WriteLine(input.Json ? response.Value :
                    $"Baseline {prepared.BaselineId:D}\nRoot-pinned anchor {input.SeenDigest}");
                return 0;
            }

            return await CliOutput.WriteAsync(input, response.Value, stdout, stderr, ct);
        }
        catch (OperationCanceledException) { return Fail("Cancelled. Check status before retrying."); }
        catch (JsonException) { return Fail("ProtocolViolation: Invalid IPC response payload."); }
        catch (ArgumentException) { return Fail("Invalid argument or file path.", 2); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return Fail("Could not read the input file or write the response.");
        }
    }

    private async Task<Result<string>> SendAsync(string? root, IpcSocketKind socket, IpcCommandKind command,
        string payload, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var path = root + UnixSocketIpcClient.SocketSuffix(socket);
        var request = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, command, Guid.NewGuid().ToString("N"), payload);
        if (command is IpcCommandKind.ConfigApply or IpcCommandKind.ConfigValidate or IpcCommandKind.ConfigImport or IpcCommandKind.ConfigImportApply &&
            (payload.Length > IpcSocketPolicy.DaemonControlMaxFrameBytes || IpcFraming.EncodeRequest(request, socket).IsFailure))
            return new InvalidValueError("Encoded configuration exceeds the 1 MiB control.sock frame limit.");

        Result<IpcResponseFrame> result;
        try
        {
            result = await _transport.SendAsync(socket, path, request, ct);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            return UnixSocketIpcClient.Unreachable(socket, path);
        }

        if (result.TryGetError(out var transportError))
            return transportError is UnavailableError ? UnixSocketIpcClient.Unreachable(socket, path) : transportError;
        var frame = result.Value;
        if (frame.RequestId != request.RequestId || frame.ProtocolVersion != request.ProtocolVersion ||
            frame.Ok != (frame.Error is null) || (!frame.Ok && frame.PayloadJson is not null))
            return new ProtocolViolationError("ProtocolViolation: Inconsistent IPC response.");
        if (frame.Error is { } error)
        {
            var message = error.Code is ErrorCode.EngineError or ErrorCode.Internal ||
                !CliOutput.IsSingleLine(error.Message) ? "Request failed." : error.Message;
            return new Refusal(error.Code, message);
        }

        if (frame.PayloadJson is { } body) return body;
        if (socket == IpcSocketKind.RootLocal && command != IpcCommandKind.RootGetStatus) return "{}";
        return new ProtocolViolationError("ProtocolViolation: Missing IPC response payload.");
    }
}
