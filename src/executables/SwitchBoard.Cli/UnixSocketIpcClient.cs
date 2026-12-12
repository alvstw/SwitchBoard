using System.Net.Sockets;
using SwitchBoard.Kernel;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli;

public interface IIpcTransport
{
    Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
        IpcRequestFrame request, CancellationToken ct = default);
}

public sealed class UnixSocketIpcClient : IIpcTransport
{
    // SECURITY INVARIANT: INV-IPC-BOUNDED. Only the two operator endpoints are reachable.
    // Bound both directions and correlate the reply before exposing its payload.
    public async Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
        IpcRequestFrame request, CancellationToken ct = default)
    {
        if (socket is not (IpcSocketKind.DaemonControl or IpcSocketKind.RootLocal) ||
            !socketPath.EndsWith(SocketSuffix(socket), StringComparison.Ordinal))
            return new ForbiddenError("Expected a SwitchBoard operator socket.");

        var encoded = IpcFraming.EncodeRequest(request, socket);
        if (encoded.TryGetError(out var error)) return error;

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(IpcSocketPolicy.DeadlineFor(request.Command));
        var token = deadline.Token;
        try
        {
            using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await client.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), token);
            using var stream = new NetworkStream(client);
            await stream.WriteAsync(encoded.Value, token);
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            await stream.ReadExactlyAsync(header, token);
            var length = IpcFraming.ReadPayloadLength(header, socket);
            if (length.TryGetError(out var lengthError)) return lengthError;

            var bytes = new byte[length.Value];
            await stream.ReadExactlyAsync(bytes, token);
            var decoded = IpcFraming.DecodeResponsePayload(bytes, socket);
            if (decoded.TryGetError(out var decodeError)) return decodeError;
            if (decoded.Value.RequestId != request.RequestId)
                return new ProtocolViolationError("IPC response does not match the request.");
            return decoded;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new TimeoutError("Request timed out. Check status before retrying.");
        }
        catch (EndOfStreamException)
        {
            return new ProtocolViolationError("Incomplete IPC response. Check status before retrying.");
        }
        catch (Exception e) when (e is IOException or SocketException or ArgumentException)
        {
            return Unreachable(socket, socketPath);
        }
    }

    internal static string SocketSuffix(IpcSocketKind socket) => socket switch
    {
        IpcSocketKind.DaemonControl => "/Library/Application Support/SwitchBoard/run/daemon/control.sock",
        IpcSocketKind.RootLocal => "/Library/Application Support/SwitchBoard/run/root-local/local.sock",
        _ => throw new ArgumentOutOfRangeException(nameof(socket)),
    };

    internal static UnavailableError Unreachable(IpcSocketKind socket, string path) =>
        new(socket == IpcSocketKind.RootLocal
            ? $"SwitchBoard root supervisor is not reachable at {path}."
            : $"SwitchBoard daemon is not reachable at {path}. For emergency guard recovery run: switchboard unseal");
}
