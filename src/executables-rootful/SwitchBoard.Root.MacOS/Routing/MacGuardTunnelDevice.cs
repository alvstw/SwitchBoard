using System.Net;
using System.Text;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Root.MacOS.Native;
using static SwitchBoard.Root.MacOS.Routing.PfRouteMessageBuilder;

namespace SwitchBoard.Root.MacOS.Routing;

/// <summary>The supervisor serializes installation, engine teardown and disposal of this handle.</summary>
public sealed class MacGuardTunnelDevice : IGuardTunnelHandle
{
    private readonly GuardDrainLoop _drain;
    private readonly RoutePrefix[] _guard;
    private readonly List<RouteEntry> _engine = [];
    private int _fd;

    private MacGuardTunnelDevice(int fd, string name, uint index, RoutePrefix[] guard, Action<long>? onDropped)
    {
        _fd = fd;
        InterfaceName = name;
        InterfaceIndex = index;
        _guard = guard;
        _drain = new GuardDrainLoop(new UtunPacketSource(fd), onDropped);
    }

    public string InterfaceName { get; }
    public uint InterfaceIndex { get; }
    public long DroppedPacketCount => _drain.DroppedPacketCount;
    public bool IsDraining => _drain.IsRunning;

    internal static int OpenSocket(int family, int type, int protocol)
    {
        var fd = DarwinNative.Socket(family, type, protocol);
        if (fd < 0)
        {
            throw new IOException("Could not open a routing or interface socket.");
        }

        if (DarwinNative.Fcntl(fd, 2, 1) < 0) // F_SETFD, FD_CLOEXEC
        {
            DarwinNative.Close(fd);
            throw new IOException("Could not isolate a routing descriptor.");
        }

        return fd;
    }

    private static uint IndexOf(string name)
    {
        if (name.Length is < 5 or > 15 || !name.StartsWith("utun", StringComparison.Ordinal) ||
            name.AsSpan(4).ContainsAnyExceptInRange('0', '9'))
        {
            throw new IOException("Invalid tunnel interface.");
        }

        var index = DarwinNative.InterfaceIndex(name);
        return index is > 0 and <= ushort.MaxValue ? index : throw new IOException("Unknown tunnel interface.");
    }

    // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
    // Guard route geometry comes from the single domain policy (GuardRoutePolicy); this OS adapter
    // validates uniqueness, non-zero prefixes, and address-family consistency without duplicating route lists.
    public static IGuardTunnelHandle Open(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long>? onDropped = null)
    {
        ArgumentNullException.ThrowIfNull(guardRoutes);
        if (guardRoutes.Count is 0 or > 64)
        {
            throw new ArgumentException("Guard route set must contain 1..64 prefixes.", nameof(guardRoutes));
        }

        var guard = guardRoutes.ToArray();
        var seen = new HashSet<RoutePrefix>();
        var sawIpv4 = false;
        var sawIpv6 = false;
        foreach (var prefix in guard)
        {
            if (prefix is null || !seen.Add(prefix) || prefix.ValidateNonZeroRoute().IsFailure)
            {
                throw new ArgumentException("Guard route set contains a duplicate or forbidden zero-network prefix.", nameof(guardRoutes));
            }

            if (prefix.IsIpv6)
            {
                sawIpv6 = true;
            }
            else
            {
                sawIpv4 = true;
            }
        }

        if (!sawIpv4 || sawIpv6 != blockIpv6)
        {
            throw new ArgumentException("Guard route address families do not match the requested IPv6 policy.", nameof(guardRoutes));
        }

        var fd = OpenSocket(32, 2, 2); // PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL
        try
        {
            var name = ConnectTunnel(fd);
            var index = IndexOf(name);
            Configure(name, blockIpv6);
            var routes = guard.Select(prefix => new RouteEntry(prefix, index)).ToArray();
            foreach (var route in routes)
            {
                PfRouteTable.Change(route, RouteOperation.Add);
            }

            PfRouteTable.Verify(routes);
            return new MacGuardTunnelDevice(fd, name, index, guard, onDropped);
        }
        catch
        {
            DarwinNative.Close(fd);
            throw;
        }
    }

    private static string ConnectTunnel(int fd)
    {
        var info = new byte[100];
        "com.apple.net.utun_control"u8.CopyTo(info.AsSpan(4));
        Control(fd, 0xc0644e03, info); // CTLIOCGINFO
        var address = new byte[32];
        address[0] = 32;
        address[1] = 32;
        address[2] = 2;
        info.AsSpan(0, 4).CopyTo(address.AsSpan(4));
        Span<byte> name = stackalloc byte[16];
        uint length = 16;
        if (DarwinNative.Connect(fd, address, 32) != 0 ||
            DarwinNative.GetSocketOption(fd, 2, 2, name, ref length) != 0 || length is 0 or > 16)
        {
            throw new IOException("Could not connect to the tunnel control.");
        }

        var flags = DarwinNative.Fcntl(fd, 3); // F_GETFL
        if (flags < 0 || DarwinNative.Fcntl(fd, 4, flags | DarwinNative.NonBlocking) != 0)
        {
            throw new IOException("Could not configure nonblocking tunnel reads.");
        }

        return Encoding.ASCII.GetString(name[..(int)length].TrimEnd((byte)0));
    }

    private static void Control(int fd, nuint command, Span<byte> bytes)
    {
        if (DarwinNative.Ioctl(fd, command, bytes) != 0)
        {
            throw new IOException("Tunnel configuration failed.");
        }
    }

    private static void Configure(string name, bool blockIpv6)
    {
        var fd = OpenSocket(Ipv4, 2, 0);
        try
        {
            var request = new byte[64];
            Encoding.ASCII.GetBytes(name, request);
            WriteAddress(request.AsSpan(16), [198, 19, 255, 1]);
            WriteAddress(request.AsSpan(32), [198, 19, 255, 2]);
            WriteAddress(request.AsSpan(48), [255, 255, 255, 252]);
            Control(fd, 0x8040691a, request); // SIOCAIFADDR
            var flags = new byte[32];
            Encoding.ASCII.GetBytes(name, flags);
            Control(fd, 0xc0206911, flags); // SIOCGIFFLAGS
            flags[16] |= 0x41; // IFF_UP | IFF_RUNNING
            Control(fd, 0x80206910, flags); // SIOCSIFFLAGS
        }
        finally
        {
            DarwinNative.Close(fd);
        }

        if (!blockIpv6)
        {
            return;
        }

        fd = OpenSocket(Ipv6, 2, 0);
        try
        {
            var request = new byte[128];
            Encoding.ASCII.GetBytes(name, request);
            WriteAddress(request.AsSpan(16), IPAddress.Parse("fd5b:5b5b::1").GetAddressBytes());
            // Leave all 28 bytes of ifra_dstaddr unspecified on this /126.
            WriteAddress(request.AsSpan(72), IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc").GetAddressBytes());
            request[100] = 0x20; // IN6_IFF_NODAD
            request.AsSpan(120, 8).Fill(0xff); // ND6_INFINITE_LIFETIME for both lifetimes
            Control(fd, 0x8080691a, request); // SIOCAIFADDR_IN6
        }
        finally
        {
            DarwinNative.Close(fd);
        }
    }

    public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
        IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway)
    {
        ObjectDisposedException.ThrowIf(_fd < 0, this);
        var index = IndexOf(engineInterfaceName);
        if (index == InterfaceIndex || _engine.Count != 0 || engineRoutes.Count is 0 or > 1024 ||
            excludeRoutes.Count > NetworkLimits.MaxRouteExcludeAddresses + 7)
        {
            throw new InvalidOperationException("Invalid or overlapping engine route operation.");
        }

        var planned = new List<RouteEntry>();
        var seen = new HashSet<RoutePrefix>();
        foreach (var prefix in engineRoutes)
        {
            if (!seen.Add(prefix) || prefix.ValidateNonZeroRoute().IsFailure || _guard.Any(prefix.Contains))
            {
                throw new IOException("Engine route conflicts with the guard.");
            }

            planned.Add(new RouteEntry(prefix, index));
        }

        foreach (var prefix in excludeRoutes)
        {
            // Reserved, loopback, multicast and link-local exclusions must never be forwarded to a router.
            if (prefix.Cidr is "0.0.0.0/8" or "127.0.0.0/8" or "169.254.0.0/16" or "224.0.0.0/4" or
                "240.0.0.0/4" or "fe80::/10" or "ff00::/8")
            {
                continue;
            }

            var gateway = prefix.IsIpv6 ? primaryIpv6Gateway : primaryIpv4Gateway;
            if (gateway is null || !seen.Add(prefix) || _guard.Any(prefix.Contains) || engineRoutes.Any(prefix.Contains))
            {
                throw new IOException("Unsafe or unreachable exclusion route.");
            }

            var entry = new RouteEntry(prefix, 0, gateway);
            entry.Message(RouteOperation.Add, 0); // Validate every next hop before the first write.
            planned.Add(entry);
        }

        try
        {
            foreach (var entry in planned)
            {
                PfRouteTable.Change(entry, RouteOperation.Add);
                _engine.Add(entry);
            }

            PfRouteTable.Verify(_engine);
        }
        catch
        {
            RemoveEngineSplitRoutes();
            throw;
        }
    }

    public bool VerifyEngineSplitRoutes()
    {
        if (_fd < 0 || _engine.Count == 0)
        {
            return false;
        }

        var snapshot = PfRouteTable.Snapshot();
        return _engine.All(route => PfRouteTable.Contains(snapshot, route));
    }

    public void RemoveEngineSplitRoutes()
    {
        if (_engine.Count == 0)
        {
            return;
        }

        var snapshot = PfRouteTable.Snapshot();
        for (var i = _engine.Count - 1; i >= 0; i--)
        {
            var route = _engine[i];
            // A vanished engine already lost its interface routes. Never delete another owner's replacement.
            if (PfRouteTable.Contains(snapshot, route))
            {
                PfRouteTable.Change(route, RouteOperation.Delete);
            }

            _engine.RemoveAt(i);
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    public void Dispose()
    {
        var fd = Interlocked.Exchange(ref _fd, -1);
        if (fd < 0)
        {
            return;
        }

        try
        {
            RemoveEngineSplitRoutes();
        }
        finally
        {
            _drain.Dispose();
            DarwinNative.Close(fd);
        }
    }
}
