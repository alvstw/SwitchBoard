using System.Net.Sockets;
using SwitchBoard.Kernel;
using SwitchBoard.Transport;
using static SwitchBoard.Daemon.Ipc.ControlDispatcher;

namespace SwitchBoard.Daemon.Ipc;

internal sealed class ControlSocketServer(ControlSocketLease lease, ControlDispatcher dispatcher, bool allowOwnUid)
{
    private const IpcSocketKind Kind = IpcSocketKind.DaemonControl;

    // SECURITY INVARIANT: INV-IPC-BOUNDED
    // One framed request per connection. Never enqueue clients behind a full set of handlers.
    internal async Task RunAsync(CancellationToken stopping)
    {
        var limit = IpcSocketPolicy.MaxConcurrentConnections(Kind);
        var clients = new List<Task>(limit);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var client = await lease.Listener.AcceptAsync(stop.Token);
                clients.RemoveAll(static task => task.IsCompleted);
                if (clients.Count >= limit) client.Dispose();
                else clients.Add(ServeAsync(client, stop.Token));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            await stop.CancelAsync();
            await Task.WhenAll(clients);
        }
    }

    private async Task ServeAsync(Socket client, CancellationToken stop)
    {
        using var connection = client;
        try
        {
            using var input = CancellationTokenSource.CreateLinkedTokenSource(stop);
            input.CancelAfter(IpcSocketPolicy.DefaultIoDeadline);
            await Task.Yield();
            if (ControlPeerAuthenticator.Authenticate(client, allowOwnUid) is not { } uid) return;
            using var stream = new NetworkStream(client);
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            await stream.ReadExactlyAsync(header, input.Token);
            if (!IpcFraming.ReadPayloadLength(header, Kind).TryGetValue(out var length)) return;
            var bytes = new byte[length];
            await stream.ReadExactlyAsync(bytes, input.Token);
            if (!IpcFraming.DecodeRequestPayload(bytes, Kind).TryGetValue(out var frame))
            {
                await ReplyAsync(stream, Failure("invalid", ErrorCode.ProtocolViolation, "Request refused."), stop);
                return;
            }

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(IpcSocketPolicy.DeadlineFor(frame.Command));
            var work = Task.Run(() => dispatcher.DispatchAsync(frame, uid, deadline.Token), deadline.Token);
            IpcResponseFrame reply;
            try { reply = await work.WaitAsync(deadline.Token); }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                try
                {
                    if (!stop.IsCancellationRequested)
                        await ReplyAsync(stream, Failure(frame.RequestId, ErrorCode.Timeout, "Request timed out."), stop);
                }
                finally
                {
                    // Release the peer promptly, but keep the slot until any non-cooperative work finishes.
                    client.Dispose();
                    await ((Task)work).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                }
                return;
            }
            catch (Exception)
            {
                reply = Failure(frame.RequestId, ErrorCode.Internal, "Request failed.");
            }
            await ReplyAsync(stream, reply, stop);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Peer disconnected, the read/write deadline elapsed or shutdown interrupted the exchange.
        }
        catch (Exception)
        {
            // Isolate unexpected connection faults to this peer so the server loop and shutdown stay clean.
        }
    }

    private static async Task ReplyAsync(NetworkStream stream, IpcResponseFrame response, CancellationToken stop)
    {
        var encoded = IpcFraming.EncodeResponse(response, Kind);
        if (encoded.IsFailure)
            encoded = IpcFraming.EncodeResponse(Failure(response.RequestId, ErrorCode.Internal, "Response too large."), Kind);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(IpcSocketPolicy.DefaultIoDeadline);
        await stream.WriteAsync(encoded.Value, deadline.Token);
    }
}
