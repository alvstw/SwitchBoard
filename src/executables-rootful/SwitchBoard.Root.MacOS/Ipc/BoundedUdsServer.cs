using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.MacOS.Ipc;

public sealed class BoundedUdsServer(
    string path,
    IpcSocketKind socketKind,
    IPeerAuthenticator authenticator,
    Func<UdsRequestContext, CancellationToken, Task<IpcResponseFrame>> handler,
    uint? groupId = null,
    string? sandboxRoot = null)
{
    // SECURITY INVARIANT: INV-IPC-BOUNDED
    // One request per connection. A slow peer consumes one slot, never an unbounded queue.
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (socketKind is not (IpcSocketKind.RootDaemon or IpcSocketKind.RootLocal))
        {
            throw new ArgumentOutOfRangeException(nameof(socketKind));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var files = new RootFilesystem(sandboxRoot);
        var fullPath = files.FullPath(path);
        // A deeply nested test checkout can exhaust Darwin's sockaddr_un even for a short sandbox name.
        // Only sandbox endpoints below this process's working directory may use a relative bind address.
        var cwd = Environment.CurrentDirectory;
        var endpoint = new UnixDomainSocketEndPoint(files.IsSandbox && fullPath.StartsWith(cwd + "/", StringComparison.Ordinal)
            ? Path.GetRelativePath(cwd, fullPath) : fullPath);
        using var parent = files.Parent(path) ?? throw new DirectoryNotFoundException();
        var directory = RootFilesystem.Inspect(parent);
        var group = groupId ?? directory.Group;
        if ((directory.Mode & 0x12) != 0 ||
            !files.IsSandbox && ((directory.Mode & 0xfff) != 0x1e8 || directory.Group != group))
        {
            throw new IOException("IPC directory ownership or permissions refused.");
        }

        var fd = (int)parent.DangerousGetHandle();
        if (DarwinNative.Lock(fd, 2 | 4) != 0)
        {
            throw new IOException("IPC directory is in use.");
        }

        if (DarwinNative.LinkStatus(fullPath, out var previous) == 0)
        {
            // lstat never follows the socket leaf. unlinkat uses the pinned, non-writable parent.
            if (!previous.IsSocket || previous.Owner != DarwinNative.GetEffectiveUid() ||
                !IsStale(endpoint) || DarwinNative.LinkStatus(fullPath, out var observed) != 0 ||
                observed.Device != previous.Device || observed.Inode != previous.Inode ||
                DarwinNative.UnlinkAt(fd, Path.GetFileName(path), 0) != 0)
            {
                throw new IOException("Refused to replace a foreign IPC entry.");
            }
        }
        else if (Marshal.GetLastPInvokeError() != 2)
        {
            throw new IOException("Could not inspect IPC entry.");
        }

        var limit = IpcSocketPolicy.MaxConcurrentConnections(socketKind);
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(endpoint);
        if (!files.IsSandbox && DarwinNative.Chown(fullPath, 0, group) != 0 ||
            DarwinNative.Chmod(fullPath, 0x1b0) != 0 ||
            DarwinNative.LinkStatus(fullPath, out var current) != 0 || !current.IsSocket ||
            (current.Mode & 0xfff) != 0x1b0 || !files.IsSandbox && (current.Owner != 0 || current.Group != group))
        {
            throw new IOException("Could not establish socket ownership and permissions.");
        }

        listener.Listen(limit);
        using var slots = new SemaphoreSlim(limit, limit);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var connections = new List<Task>(limit);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var socket = await listener.AcceptAsync(stop.Token);
                if (!slots.Wait(0))
                {
                    socket.Dispose();
                    continue;
                }

                connections.RemoveAll(static task => task.IsCompleted);
                connections.Add(ServeAsync(socket, slots, stop.Token));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
        finally
        {
            stop.Cancel();
            listener.Dispose();
            await Task.WhenAll(connections);
        }
    }

    private static bool IsStale(UnixDomainSocketEndPoint endpoint)
    {
        using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified) { Blocking = false };
        try
        {
            probe.Connect(endpoint);
            return false;
        }
        catch (SocketException error)
        {
            return error.SocketErrorCode == SocketError.ConnectionRefused;
        }
    }

    private async Task ServeAsync(Socket socket, SemaphoreSlim slots, CancellationToken stop)
    {
        try
        {
            await Task.Yield();
            if (authenticator.Authenticate(socket, socketKind) is not { } peer)
            {
                return;
            }

            using var stream = new NetworkStream(socket);
            using var input = CancellationTokenSource.CreateLinkedTokenSource(stop);
            input.CancelAfter(IpcSocketPolicy.DefaultIoDeadline);
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            await stream.ReadExactlyAsync(header, input.Token);
            if (!IpcFraming.ReadPayloadLength(header, socketKind).TryGetValue(out var length))
            {
                return;
            }

            var bytes = new byte[length];
            IpcRequestFrame request;
            try
            {
                await stream.ReadExactlyAsync(bytes, input.Token);
                if (!IpcFraming.DecodeRequestPayload(bytes, socketKind).TryGetValue(out var decodedRequest) ||
                    !IpcSocketPolicy.IsAllowed(socketKind, decodedRequest.Command))
                {
                    await ReplyAsync(stream, Failure("invalid", ErrorCode.ProtocolViolation, "Request refused."), stop);
                    return;
                }

                request = decodedRequest;
            }
            finally
            {
                // SECURITY INVARIANT: INV-SECRETS-ISOLATED
                // Zero the raw IPC receive buffer immediately so submitted exit secrets do not linger in Root RAM.
                CryptographicOperations.ZeroMemory(bytes);
            }

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(IpcSocketPolicy.DeadlineFor(request.Command));
            var context = new UdsRequestContext(socketKind, peer, request);
            var work = Task.Run(() => handler(context, deadline.Token), deadline.Token);
            try
            {
                var response = await work.WaitAsync(deadline.Token);
                if (response.RequestId != request.RequestId)
                {
                    throw new InvalidDataException();
                }

                await ReplyAsync(stream, response, stop);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                // Hold the slot until a non-cooperative handler has actually stopped.
                try
                {
                    if (!stop.IsCancellationRequested)
                    {
                        await ReplyAsync(stream, Failure(request.RequestId, ErrorCode.Timeout, "Request timed out."), stop);
                    }
                }
                finally
                {
                    socket.Dispose();
                    await ((Task)work).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                }
            }
            catch (Exception) when (!stop.IsCancellationRequested)
            {
                await ReplyAsync(stream, Failure(request.RequestId, ErrorCode.Internal, "Request failed."), stop);
            }
        }
        catch (Exception)
        {
            // An aborted connection or an unavailable authenticator closes only this peer.
        }
        finally
        {
            socket.Dispose();
            slots.Release();
        }
    }

    private static IpcResponseFrame Failure(string id, ErrorCode code, string message) =>
        new(IpcSocketPolicy.ProtocolVersion, id, false, Error: new IpcErrorDto(code, message));

    private async Task ReplyAsync(NetworkStream stream, IpcResponseFrame response, CancellationToken stop)
    {
        var encoded = IpcFraming.EncodeResponse(response, socketKind);
        if (encoded.IsFailure)
        {
            encoded = IpcFraming.EncodeResponse(Failure(response.RequestId, ErrorCode.Internal, "Response refused."), socketKind);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(IpcSocketPolicy.DefaultIoDeadline);
        await stream.WriteAsync(encoded.Value, deadline.Token);
    }
}
