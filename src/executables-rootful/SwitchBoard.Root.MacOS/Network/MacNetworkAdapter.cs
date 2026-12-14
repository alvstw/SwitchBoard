using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using SwitchBoard.Kernel;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;

namespace SwitchBoard.Root.MacOS.Network;

/// <summary>
/// One observed non-tunnel primary default gateway bound to its physical Darwin interface identity.
/// </summary>
public sealed record PrimaryGateway(string Address, ushort InterfaceIndex, string InterfaceName);

/// <summary>
/// Observed non-tunnel primary default gateways discovered from the Darwin routing table.
/// </summary>
public sealed record PrimaryGateways(PrimaryGateway? Ipv4, PrimaryGateway? Ipv6)
{
    public PrimaryGateways(string? ipv4Gateway, string? ipv6Gateway)
        : this(
            ipv4Gateway is not null ? new PrimaryGateway(ipv4Gateway, 0, string.Empty) : null,
            ipv6Gateway is not null ? new PrimaryGateway(ipv6Gateway, 0, string.Empty) : null)
    {
    }

    public string? Ipv4Gateway => Ipv4?.Address;
    public string? Ipv6Gateway => Ipv6?.Address;
}

/// <summary>
/// Unified macOS host network adapter consolidating guard tunnel lifecycle, kernel engine-tunnel
/// verification, primary physical gateway discovery, ephemeral session DNS, and system proxy reconciliation.
/// </summary>
public interface IMacNetworkAdapter
{
    IGuardTunnelHandle OpenGuardTunnel(
        bool blockIpv6,
        IReadOnlyList<RoutePrefix> guardRoutes,
        Action<long>? onDropped = null);

    UnitResult VerifyEngineTunnelInterface(
        string engineInterfaceName,
        string guardInterfaceName,
        string expectedIpv4Address);

    UnitResult VerifyEngineProxyListeners(
        int enginePid,
        int? httpPort,
        int? socksPort);

    PrimaryGateways ReadPrimaryGateways(
        string? guardInterfaceName,
        string? engineInterfaceName);

    ISessionDnsHandle OpenSessionDns(string dnsTargetIpv4);

    void ApplySystemProxy(
        int? httpPort,
        int? socksPort,
        IReadOnlyList<string> bypassHosts,
        long generation,
        TimeProvider clock);

    SystemProxyRestoreReport RestoreSystemProxy(TimeProvider clock);
}

public sealed class MacNetworkAdapter(SystemProxyReconciler systemProxy) : IMacNetworkAdapter
{
    private const uint IffUp = 0x1;
    private const byte AfInet = 2;
    private const int ProcPidListFds = 1;
    private const int ProcPidFdSocketInfo = 3;
    private const uint ProxFdTypeSocket = 2;
    private const int ProcFdInfoSize = 8;
    private const int SocketFdInfoSize = 792;
    private const int SockStream = 1;
    private const int SockInfoTcp = 2;
    private const int TsiSListen = 1;
    private const byte IniIpv4 = 1;
    private const int MaxFdListBytes = 4 * 1024 * 1024;

    public IGuardTunnelHandle OpenGuardTunnel(
        bool blockIpv6,
        IReadOnlyList<RoutePrefix> guardRoutes,
        Action<long>? onDropped = null) =>
        MacGuardTunnelDevice.Open(blockIpv6, guardRoutes, onDropped);

    public UnitResult VerifyEngineTunnelInterface(
        string engineInterfaceName,
        string guardInterfaceName,
        string expectedIpv4Address) =>
        VerifyEngineTunnelInterfaceCore(engineInterfaceName, guardInterfaceName, expectedIpv4Address);

    public UnitResult VerifyEngineProxyListeners(
        int enginePid,
        int? httpPort,
        int? socksPort) =>
        VerifyEngineProxyListenersCore(enginePid, httpPort, socksPort);

    public PrimaryGateways ReadPrimaryGateways(
        string? guardInterfaceName,
        string? engineInterfaceName) =>
        PfRouteTable.ReadPrimaryGateways(guardInterfaceName, engineInterfaceName);

    public ISessionDnsHandle OpenSessionDns(string dnsTargetIpv4) =>
        MacSessionDnsController.Open(dnsTargetIpv4);

    public void ApplySystemProxy(
        int? httpPort,
        int? socksPort,
        IReadOnlyList<string> bypassHosts,
        long generation,
        TimeProvider clock) =>
        systemProxy.Apply(httpPort, socksPort, bypassHosts, generation, clock);

    public SystemProxyRestoreReport RestoreSystemProxy(TimeProvider clock) =>
        systemProxy.Restore(clock);

    // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
    // Confirms directly in the Darwin kernel via getifaddrs + if_nametoindex that the engine's reported utun
    // exists, is distinct from the guard tunnel, is IFF_UP, and owns the exact expected synthetic-pool host IPv4.
    internal static unsafe UnitResult VerifyEngineTunnelInterfaceCore(
        string engineInterfaceName,
        string guardInterfaceName,
        string expectedIpv4Address)
    {
        if (!IsValidUtunName(engineInterfaceName))
        {
            return new SecurityViolationError("Engine tunnel interface name is invalid.");
        }

        if (string.Equals(engineInterfaceName, guardInterfaceName, StringComparison.Ordinal))
        {
            return new SecurityViolationError("Engine tunnel interface must not equal the guard tunnel interface.");
        }

        if (!IPAddress.TryParse(expectedIpv4Address, out var expectedIp)
            || expectedIp.AddressFamily != AddressFamily.InterNetwork
            || !string.Equals(expectedIp.ToString(), expectedIpv4Address, StringComparison.Ordinal))
        {
            return new InvalidValueError("Expected a canonical IPv4 address for engine tunnel verification.");
        }

        var engineIndex = DarwinNative.InterfaceIndex(engineInterfaceName);
        if (engineIndex is 0 or > ushort.MaxValue)
        {
            return new UnavailableError("Engine tunnel interface is absent from the kernel.");
        }

        var guardIndex = string.IsNullOrEmpty(guardInterfaceName) ? 0u : DarwinNative.InterfaceIndex(guardInterfaceName);
        if (guardIndex != 0 && engineIndex == guardIndex)
        {
            return new SecurityViolationError("Engine tunnel interface index collides with the guard tunnel.");
        }

        Span<byte> expectedBytes = stackalloc byte[4];
        expectedIp.TryWriteBytes(expectedBytes, out _);

        if (DarwinNative.GetInterfaceAddresses(out var head) != 0 || head == 0)
        {
            return new UnavailableError("Could not enumerate kernel network interfaces.");
        }

        try
        {
            var sawInterfaceUp = false;
            var sawExpectedIpv4 = false;

            // Darwin struct ifaddrs (64-bit arm64/x64):
            // offset 0: ifa_next (8), offset 8: ifa_name (8), offset 16: ifa_flags (4), offset 24: ifa_addr (8).
            for (var cursor = head; cursor != 0; cursor = Marshal.ReadIntPtr(cursor, 0))
            {
                var namePtr = Marshal.ReadIntPtr(cursor, 8);
                if (namePtr == 0)
                {
                    continue;
                }

                var name = Marshal.PtrToStringUTF8(namePtr);
                if (!string.Equals(name, engineInterfaceName, StringComparison.Ordinal))
                {
                    continue;
                }

                var flags = unchecked((uint)Marshal.ReadInt32(cursor, 16));
                if ((flags & IffUp) == 0)
                {
                    continue;
                }

                sawInterfaceUp = true;

                var addrPtr = Marshal.ReadIntPtr(cursor, 24);
                if (addrPtr == 0)
                {
                    continue;
                }

                var saLen = *(byte*)addrPtr;
                var saFamily = *((byte*)addrPtr + 1);
                if (saFamily == AfInet && saLen >= 8)
                {
                    var observed = new ReadOnlySpan<byte>((byte*)addrPtr + 4, 4);
                    if (observed.SequenceEqual(expectedBytes))
                    {
                        sawExpectedIpv4 = true;
                        break;
                    }
                }
            }

            if (!sawInterfaceUp)
            {
                return new UnavailableError("Engine tunnel interface is not up in the kernel.");
            }

            if (!sawExpectedIpv4)
            {
                return new SecurityViolationError("Engine tunnel interface does not hold the expected IPv4 address.");
            }

            return UnitResult.Success();
        }
        finally
        {
            DarwinNative.FreeInterfaceAddresses(head);
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Confirms directly in the Darwin kernel via libproc (proc_pidinfo + proc_pidfdinfo) that the supervised
    // engine PID owns an active TCP LISTEN socket reachable on 127.0.0.1 for every required System Proxy port
    // before Root mutates SCPreferences.
    internal static UnitResult VerifyEngineProxyListenersCore(int enginePid, int? httpPort, int? socksPort)
    {
        if (enginePid <= 0)
        {
            return new SecurityViolationError("Invalid engine process id for listener verification.");
        }

        if (httpPort is < 1 or > 65535 || socksPort is < 1 or > 65535)
        {
            return new InvalidValueError("Invalid system proxy listener port.");
        }

        if (httpPort is null && socksPort is null)
        {
            return UnitResult.Success();
        }

        var neededSize = DarwinNative.ProcPidInfoSize(enginePid, ProcPidListFds, 0, 0, 0);
        if (neededSize <= 0 || neededSize > MaxFdListBytes)
        {
            return new UnavailableError("Could not enumerate supervised engine file descriptors.");
        }

        var capacity = Math.Min(MaxFdListBytes, neededSize + 4096);
        var fdBuffer = new byte[capacity];
        var observedSize = DarwinNative.ProcPidInfo(enginePid, ProcPidListFds, 0, fdBuffer, fdBuffer.Length);
        if (observedSize <= 0)
        {
            return new UnavailableError("Could not observe supervised engine file descriptors.");
        }

        var needHttp = httpPort.HasValue;
        var needSocks = socksPort.HasValue;
        var foundHttp = !needHttp;
        var foundSocks = !needSocks;

        Span<byte> sockInfo = stackalloc byte[SocketFdInfoSize];
        var entryCount = observedSize / ProcFdInfoSize;
        for (var i = 0; i < entryCount && (!foundHttp || !foundSocks); i++)
        {
            var entryOffset = i * ProcFdInfoSize;
            var fd = BinaryPrimitives.ReadInt32LittleEndian(fdBuffer.AsSpan(entryOffset, 4));
            var fdType = BinaryPrimitives.ReadUInt32LittleEndian(fdBuffer.AsSpan(entryOffset + 4, 4));
            if (fdType != ProxFdTypeSocket)
            {
                continue;
            }

            sockInfo.Clear();
            var infoBytes = DarwinNative.ProcPidFdInfo(enginePid, fd, ProcPidFdSocketInfo, sockInfo, SocketFdInfoSize);
            if (infoBytes < SocketFdInfoSize)
            {
                continue;
            }

            // Verified Darwin x86_64/arm64 struct socket_fdinfo offsets (sizeof = 792):
            // 176: soi_type, 184: soi_family, 256: soi_kind, 268: insi_lport (network byte order in low 16 bits),
            // 288: insi_vflag, 324: ina_46.i46a_addr4, 344: tcpsi_state.
            var soiType = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(176, 4));
            var soiFamily = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(184, 4));
            var soiKind = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(256, 4));
            var tcpState = BinaryPrimitives.ReadInt32LittleEndian(sockInfo.Slice(344, 4));
            if (soiType != SockStream
                || (soiFamily != 2 && soiFamily != 30)
                || soiKind != SockInfoTcp
                || tcpState != TsiSListen)
            {
                continue;
            }

            var vflag = sockInfo[288];
            if ((vflag & IniIpv4) == 0)
            {
                continue;
            }

            // SystemProxyReconciler points macOS services to 127.0.0.1:<port>, so the listener must bind 127.0.0.1 or 0.0.0.0/::.
            var addr4 = sockInfo.Slice(324, 4);
            var reachesLoopback = (addr4[0] == 127 && addr4[1] == 0 && addr4[2] == 0 && addr4[3] == 1)
                || (addr4[0] == 0 && addr4[1] == 0 && addr4[2] == 0 && addr4[3] == 0);
            if (!reachesLoopback)
            {
                continue;
            }

            var listenPort = BinaryPrimitives.ReadUInt16BigEndian(sockInfo.Slice(268, 2));
            if (needHttp && listenPort == httpPort!.Value)
            {
                foundHttp = true;
            }

            if (needSocks && listenPort == socksPort!.Value)
            {
                foundSocks = true;
            }
        }

        if (!foundHttp || !foundSocks)
        {
            return new UnavailableError("Supervised engine proxy listener is not active on the expected loopback port.");
        }

        return UnitResult.Success();
    }

    private static bool IsValidUtunName(string? value)
    {
        if (value is null || value.Length is < 5 or > 8 || !value.StartsWith("utun", StringComparison.Ordinal))
        {
            return false;
        }

        var suffix = value.AsSpan(4);
        if (suffix.Length > 1 && suffix[0] == '0')
        {
            return false;
        }

        return !suffix.ContainsAnyExceptInRange('0', '9');
    }
}
