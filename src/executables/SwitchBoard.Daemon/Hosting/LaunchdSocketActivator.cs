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
    private const int SolSocket = 0xffff;
    private const int SoType = 0x1008;
    private const int SockStream = 1;
    private const int AfInet = 2;
    private const int AfInet6 = 30;
    private const int ProcPidFdSocketInfo = 3;
    private const int SocketFdInfoSize = 792;
    private const int SockInfoTcp = 2;
    private const int TsiSListen = 1;
    private const byte IniIpv4 = 1;
    private const byte IniIpv6 = 2;
    private readonly Dictionary<ulong, Socket> _listeners = [];

    [LibraryImport(LibSystem, EntryPoint = "launch_activate_socket", StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial int Activate(string name, out int* descriptors, out nuint count);

    [LibraryImport(LibSystem, EntryPoint = "getsockname")]
    private static partial int GetSocketName(int fd, Span<byte> address, ref uint length);

    [LibraryImport(LibSystem, EntryPoint = "getsockopt")]
    private static partial int GetSocketOption(int fd, int level, int option, out int value, ref uint length);

    [LibraryImport(LibSystem, EntryPoint = "getpid")]
    private static partial int GetPid();

    [LibraryImport(LibSystem, EntryPoint = "proc_pidfdinfo")]
    private static partial int ProcPidFdInfo(int pid, int fd, int flavor, Span<byte> buffer, int bufferSize);

    [LibraryImport(LibSystem, EntryPoint = "free")]
    private static unsafe partial void Free(void* address);

    [LibraryImport(LibSystem, EntryPoint = "close")]
    private static partial int Close(int fd);

    [LibraryImport(LibSystem, EntryPoint = "dup")]
    internal static partial int DuplicateDescriptorForTesting(int fd);

    // SECURITY INVARIANT: INV-LAUNCHD-LOOPBACK-ONLY
    // Validate the whole set before Kestrel can take even the first listener.
    // macOS XNU does not support getsockopt(SO_ACCEPTCONN) (returns ENOPROTOOPT); inspect the kernel
    // socket table directly via proc_pidfdinfo(PROC_PIDFDSOCKETINFO) to prove TCP TSI_S_LISTEN state.
    internal unsafe void Acquire(string name)
    {
        if (Activate(name, out var descriptors, out var count) != 0)
            throw new IOException("Could not activate HTTPS listeners.");
        try
        {
            if (descriptors == null || count is 0 or > 2) throw new IOException("Invalid HTTPS listener count.");
            AcquireValidated(new Span<int>(descriptors, (int)count), DaemonOptions.ProductionPort);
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

    internal void AcquireForTesting(int[] descriptors, int expectedPort)
    {
        ArgumentNullException.ThrowIfNull(descriptors);
        var copy = (int[])descriptors.Clone();
        try
        {
            AcquireValidated(copy, expectedPort);
        }
        finally
        {
            foreach (var fd in copy)
                if (fd >= 0) Close(fd);
        }
    }

    private void AcquireValidated(Span<int> descriptors, int expectedPort)
    {
        try
        {
            if (descriptors.Length is 0 or > 2) throw new IOException("Invalid HTTPS listener count.");
            bool seenIpv4 = false, seenIpv6 = false;
            for (var i = 0; i < descriptors.Length; i++)
            {
                var fd = descriptors[i];
                if (!TryGetExpectedLoopbackFamily(fd, expectedPort, out var family))
                    throw new IOException("Unexpected HTTPS listener address.");
                if (!HasOption(fd, SoType, SockStream) || !IsListeningTcpSocket(fd, family, expectedPort))
                    throw new IOException("Expected a listening TCP socket.");
                if (family == AfInet)
                {
                    if (seenIpv4) throw new IOException("Duplicate HTTPS listener family.");
                    seenIpv4 = true;
                }
                else
                {
                    if (seenIpv6) throw new IOException("Duplicate HTTPS listener family.");
                    seenIpv6 = true;
                }
            }
            for (var i = 0; i < descriptors.Length; i++)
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
    }

    private static bool HasOption(int fd, int option, int expected)
    {
        uint size = sizeof(int);
        return GetSocketOption(fd, SolSocket, option, out var value, ref size) == 0 &&
            size == sizeof(int) && value == expected;
    }

    internal static bool IsListeningLoopbackTcpSocket(int fd, int expectedPort = DaemonOptions.ProductionPort) =>
        TryGetExpectedLoopbackFamily(fd, expectedPort, out var family) &&
        HasOption(fd, SoType, SockStream) &&
        IsListeningTcpSocket(fd, family, expectedPort);

    private static bool IsListeningTcpSocket(int fd, int expectedFamily, int expectedPort)
    {
        if (fd < 0 || expectedPort is < 1 or > 65535) return false;
        Span<byte> sockInfo = stackalloc byte[SocketFdInfoSize];
        var observed = ProcPidFdInfo(GetPid(), fd, ProcPidFdSocketInfo, sockInfo, SocketFdInfoSize);
        if (observed < SocketFdInfoSize) return false;

        // Verified Darwin x86_64/arm64 struct socket_fdinfo offsets (sizeof = 792):
        // 176: soi_type, 184: soi_family, 256: soi_kind, 268: insi_lport (network byte order in low 16 bits),
        // 288: insi_vflag, 312: insi_laddr.ina_6, 324: insi_laddr.ina_46.i46a_addr4, 344: tcpsi_state.
        var soiType = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(176, 4));
        var soiFamily = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(184, 4));
        var soiKind = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(256, 4));
        var tcpState = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(344, 4));
        var listenPort = BinaryPrimitives.ReadUInt16BigEndian(sockInfo.Slice(268, 2));
        if (soiType != SockStream || soiFamily != expectedFamily || soiKind != SockInfoTcp ||
            tcpState != TsiSListen || listenPort != expectedPort)
            return false;

        var vflag = sockInfo[288];
        return expectedFamily switch
        {
            AfInet => (vflag & IniIpv4) != 0 && sockInfo.Slice(324, 4).SequenceEqual(IPAddress.Loopback.GetAddressBytes()),
            AfInet6 => (vflag & IniIpv6) != 0 && sockInfo.Slice(312, 16).SequenceEqual(IPAddress.IPv6Loopback.GetAddressBytes()),
            _ => false,
        };
    }

    internal static bool IsLoopbackListener(int fd) =>
        TryGetExpectedLoopbackFamily(fd, DaemonOptions.ProductionPort, out _);

    private static bool TryGetExpectedLoopbackFamily(int fd, int expectedPort, out int family)
    {
        family = 0;
        Span<byte> address = stackalloc byte[128];
        uint length = (uint)address.Length;
        return fd >= 0 && GetSocketName(fd, address, ref length) == 0 && length <= address.Length &&
            TryParseExpectedAddress(address[..(int)length], expectedPort, out family);
    }

    internal static bool IsExpectedAddress(ReadOnlySpan<byte> address) =>
        TryParseExpectedAddress(address, DaemonOptions.ProductionPort, out _);

    private static bool TryParseExpectedAddress(ReadOnlySpan<byte> address, int expectedPort, out int family)
    {
        family = 0;
        // Darwin sockaddr_in and sockaddr_in6 have a one-byte length followed by a one-byte family.
        if (expectedPort is < 1 or > 65535 || address.Length is not (16 or 28) || address[0] != address.Length ||
            BinaryPrimitives.ReadUInt16BigEndian(address[2..]) != expectedPort)
            return false;
        var matched = (address[1], address.Length) switch
        {
            (AfInet, 16) => address[4..8].SequenceEqual(IPAddress.Loopback.GetAddressBytes()),
            (AfInet6, 28) => address[8..24].SequenceEqual(IPAddress.IPv6Loopback.GetAddressBytes()),
            _ => false,
        };
        if (matched) family = address[1];
        return matched;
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
