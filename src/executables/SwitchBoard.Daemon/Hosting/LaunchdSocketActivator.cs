using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace SwitchBoard.Daemon.Hosting;

internal sealed partial class LaunchdSocketActivator : IDisposable
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private readonly Dictionary<ulong, Socket> _listeners = [];

    [LibraryImport(LibSystem, EntryPoint = "launch_activate_socket", StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int Activate(string name, out int* descriptors, out nuint count);

    [LibraryImport(LibSystem, EntryPoint = "getsockname")]
    private static partial int GetSocketName(int fd, Span<byte> address, ref uint length);

    [LibraryImport(LibSystem, EntryPoint = "getsockopt")]
    private static partial int GetSocketOption(int fd, int level, int option, out int value, ref uint length);

    [LibraryImport(LibSystem, EntryPoint = "free")]
    private static unsafe partial void Free(void* address);

    [LibraryImport(LibSystem, EntryPoint = "close")]
    private static partial int Close(int fd);

    // SECURITY INVARIANT: INV-LAUNCHD-LOOPBACK-ONLY
    // Validate the whole set before Kestrel can take even the first listener.
    internal unsafe void Acquire(string name)
    {
        if (Activate(name, out var descriptors, out var count) != 0)
            throw new IOException("Could not activate HTTPS listeners.");
        try
        {
            if (descriptors == null || count is 0 or > 2) throw new IOException("Invalid HTTPS listener count.");
            for (nuint i = 0; i < count; i++)
            {
                var fd = descriptors[i];
                if (!IsLoopbackListener(fd)) throw new IOException("Unexpected HTTPS listener address.");
                const int socketType = 0x1008, acceptConnection = 0x0002;
                if (!HasOption(fd, socketType, (int)SocketType.Stream) || !HasOption(fd, acceptConnection, 1))
                    throw new IOException("Expected a listening TCP socket.");
            }
            for (nuint i = 0; i < count; i++)
            {
                var fd = descriptors[i];
                var handle = new SafeSocketHandle(fd, ownsHandle: true);
                descriptors[i] = -1;
                try { _listeners.Add((ulong)fd, new Socket(handle)); }
                catch { handle.Dispose(); throw; }
            }
        }
        catch
        {
            Dispose();
            throw;
        }
        finally
        {
            if (descriptors != null)
            {
                for (nuint i = 0; i < count; i++)
                    if (descriptors[i] >= 0) Close(descriptors[i]);
                Free(descriptors);
            }
        }
    }

    private static bool HasOption(int fd, int option, int expected)
    {
        const int socketLevel = 0xffff;
        uint size = sizeof(int);
        return GetSocketOption(fd, socketLevel, option, out var value, ref size) == 0 &&
            size == sizeof(int) && value == expected;
    }

    internal static bool IsLoopbackListener(int fd)
    {
        Span<byte> address = stackalloc byte[128];
        uint length = (uint)address.Length;
        return fd >= 0 && GetSocketName(fd, address, ref length) == 0 && length <= address.Length &&
            IsExpectedAddress(address[..(int)length]);
    }

    internal static bool IsExpectedAddress(ReadOnlySpan<byte> address)
    {
        // Darwin sockaddr_in and sockaddr_in6 have a one-byte length followed by a one-byte family.
        if (address.Length is not (16 or 28) || address[0] != address.Length ||
            BinaryPrimitives.ReadUInt16BigEndian(address[2..]) != DaemonOptions.ProductionPort)
            return false;
        return (address[1], address.Length) switch
        {
            (2, 16) => address[4..8].SequenceEqual(IPAddress.Loopback.GetAddressBytes()),
            (30, 28) => address[8..24].SequenceEqual(IPAddress.IPv6Loopback.GetAddressBytes()),
            _ => false,
        };
    }

    internal void Configure(KestrelServerOptions server, X509Certificate2 certificate)
    {
        foreach (var descriptor in _listeners.Keys)
            server.ListenHandle(descriptor, listen => UseTls(listen, certificate));
    }

    internal static void UseTls(ListenOptions listen, X509Certificate2 certificate) =>
        listen.UseHttps(certificate, options => options.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13);

    // Transfer ownership only when the transport actually binds. Dispose closes unclaimed descriptors on startup failure.
    internal Socket TakeListener(EndPoint endpoint)
    {
        lock (_listeners)
        {
            if (endpoint is FileHandleEndPoint handle && _listeners.Remove(handle.FileHandle, out var socket))
                return socket;
            throw new IOException("Unexpected HTTPS endpoint.");
        }
    }

    public void Dispose()
    {
        lock (_listeners)
        {
            foreach (var socket in _listeners.Values) socket.Dispose();
            _listeners.Clear();
        }
    }
}
