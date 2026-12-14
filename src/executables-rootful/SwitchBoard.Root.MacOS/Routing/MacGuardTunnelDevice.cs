using System.Net;
using System.Text;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Root.MacOS.Native;
using static SwitchBoard.Root.MacOS.Routing.PfRouteMessageBuilder;

namespace SwitchBoard.Root.MacOS.Routing;

/// <summary>The supervisor serializes installation, engine teardown and disposal of this handle.</summary>
public sealed class MacGuardTunnelDevice : IGuardTunnelHandle
{
    private static readonly RoutePrefix[] CanonicalGuardPrefixes =
    [
        RoutePrefix.Create("0.0.0.0/1").Value,
        RoutePrefix.Create("128.0.0.0/1").Value,
        RoutePrefix.Create("2000::/3").Value,
        RoutePrefix.Create("fc00::/7").Value,
    ];

    private readonly GuardDrainLoop _drain;
    private readonly List<RoutePrefix> _guard;
    private readonly HashSet<RoutePrefix> _knownGuardPrefixes;
    private readonly List<RouteEntry> _engine = [];
    private bool _ipv6Configured;
    private int _fd;

    private MacGuardTunnelDevice(int fd, string name, uint index, RoutePrefix[] guard, bool ipv6Configured, Action<long>? onDropped)
    {
        _fd = fd;
        InterfaceName = name;
        InterfaceIndex = index;
        _guard = [.. guard];
        _knownGuardPrefixes = [.. CanonicalGuardPrefixes, .. guard];
        _ipv6Configured = ipv6Configured;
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
            return new MacGuardTunnelDevice(fd, name, index, guard, blockIpv6, onDropped);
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

        ConfigureIpv6(name);
    }

    private static void ConfigureIpv6(string name)
    {
        var fd = OpenSocket(Ipv6, 2, 0);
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

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL & INV-GUARD-ROUTES-DISJOINT
    // Updates guard routes strictly in place on the active utun without ever dropping IPv4 guard coverage:
    // adds and verifies new routes before removing obsolete IPv6 routes.
    public void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes)
    {
        ObjectDisposedException.ThrowIf(_fd < 0, this);
        ArgumentNullException.ThrowIfNull(guardRoutes);
        if (guardRoutes.Count is 0 or > 64)
        {
            throw new ArgumentException("Guard route set must contain 1..64 prefixes.", nameof(guardRoutes));
        }

        var desired = new HashSet<RoutePrefix>();
        var sawIpv4 = false;
        var sawIpv6 = false;
        foreach (var prefix in guardRoutes)
        {
            if (prefix is null || !desired.Add(prefix) || prefix.ValidateNonZeroRoute().IsFailure)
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

        // Never drop any active IPv4 guard route in place.
        foreach (var existing in _guard)
        {
            if (!existing.IsIpv6 && !desired.Contains(existing))
            {
                throw new InvalidOperationException("Cannot drop an active IPv4 guard route in place.");
            }
        }

        ReconcileGuardRoutesCore(
            PfRouteTable.Snapshot,
            static (snapshot, entry) => PfRouteTable.Contains(snapshot, entry),
            PfRouteTable.Change,
            _guard,
            _knownGuardPrefixes,
            InterfaceIndex,
            blockIpv6,
            guardRoutes,
            () =>
            {
                if (!_ipv6Configured)
                {
                    ConfigureIpv6(InterfaceName);
                    _ipv6Configured = true;
                }
            });
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Reconciles the complete known guard-prefix set against live kernel routes for this tunnel interface,
    // ensuring both required route presence AND obsolete guard-route absence are verified after every update.
    internal static void ReconcileGuardRoutesCore<TSnapshot>(
        Func<TSnapshot> readSnapshot,
        Func<TSnapshot, RouteEntry, bool> contains,
        Action<RouteEntry, RouteOperation> changeRoute,
        List<RoutePrefix> trackedGuard,
        HashSet<RoutePrefix> knownGuardPrefixes,
        uint interfaceIndex,
        bool blockIpv6,
        IReadOnlyList<RoutePrefix> guardRoutes,
        Action ensureIpv6Configured)
    {
        foreach (var prefix in CanonicalGuardPrefixes)
        {
            knownGuardPrefixes.Add(prefix);
        }

        foreach (var prefix in trackedGuard)
        {
            knownGuardPrefixes.Add(prefix);
        }

        var desired = new HashSet<RoutePrefix>(guardRoutes);
        foreach (var prefix in desired)
        {
            knownGuardPrefixes.Add(prefix);
        }

        var desiredEntries = guardRoutes.Select(p => new RouteEntry(p, interfaceIndex)).ToArray();
        var obsoleteEntries = knownGuardPrefixes
            .Where(p => !desired.Contains(p))
            .Select(p => new RouteEntry(p, interfaceIndex))
            .ToArray();

        var kernelSnapshot = readSnapshot();
        var toAdd = desiredEntries.Where(entry => !contains(kernelSnapshot, entry)).ToList();
        var toRemove = obsoleteEntries.Where(entry => contains(kernelSnapshot, entry)).ToList();

        if (toAdd.Count == 0 && toRemove.Count == 0)
        {
            try
            {
                VerifyPresenceAndAbsence(readSnapshot, contains, desiredEntries, obsoleteEntries);
            }
            catch
            {
                ReconcileGuardBookkeepingFromKernel(readSnapshot, contains, trackedGuard, knownGuardPrefixes, interfaceIndex);
                throw;
            }

            trackedGuard.Clear();
            trackedGuard.AddRange(guardRoutes);
            return;
        }

        if (blockIpv6)
        {
            ensureIpv6Configured();
        }

        var added = new List<RouteEntry>(toAdd.Count);
        try
        {
            foreach (var entry in toAdd)
            {
                changeRoute(entry, RouteOperation.Add);
                added.Add(entry);
            }

            if (added.Count > 0)
            {
                var afterAdd = readSnapshot();
                if (added.Any(entry => !contains(afterAdd, entry)))
                {
                    throw new IOException("An installed guard route could not be verified.");
                }
            }
        }
        catch
        {
            for (var i = added.Count - 1; i >= 0; i--)
            {
                try
                {
                    changeRoute(added[i], RouteOperation.Delete);
                }
                catch (IOException)
                {
                }
            }

            ReconcileGuardBookkeepingFromKernel(readSnapshot, contains, trackedGuard, knownGuardPrefixes, interfaceIndex);
            throw;
        }

        if (toRemove.Count > 0)
        {
            var removed = new List<RouteEntry>(toRemove.Count);
            try
            {
                var snapshot = readSnapshot();
                foreach (var entry in toRemove)
                {
                    if (contains(snapshot, entry))
                    {
                        changeRoute(entry, RouteOperation.Delete);
                        removed.Add(entry);
                    }
                }
            }
            catch
            {
                for (var i = removed.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        changeRoute(removed[i], RouteOperation.Add);
                    }
                    catch (IOException)
                    {
                    }
                }

                for (var i = added.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        changeRoute(added[i], RouteOperation.Delete);
                    }
                    catch (IOException)
                    {
                    }
                }

                ReconcileGuardBookkeepingFromKernel(readSnapshot, contains, trackedGuard, knownGuardPrefixes, interfaceIndex);
                throw;
            }
        }

        try
        {
            VerifyPresenceAndAbsence(readSnapshot, contains, desiredEntries, obsoleteEntries);
        }
        catch
        {
            ReconcileGuardBookkeepingFromKernel(readSnapshot, contains, trackedGuard, knownGuardPrefixes, interfaceIndex);
            throw;
        }

        trackedGuard.Clear();
        trackedGuard.AddRange(guardRoutes);
    }

    private static void VerifyPresenceAndAbsence<TSnapshot>(
        Func<TSnapshot> readSnapshot,
        Func<TSnapshot, RouteEntry, bool> contains,
        IReadOnlyList<RouteEntry> desiredEntries,
        IReadOnlyList<RouteEntry> obsoleteEntries)
    {
        var snapshot = readSnapshot();
        if (desiredEntries.Any(entry => !contains(snapshot, entry)))
        {
            throw new IOException("An installed guard route could not be verified.");
        }

        if (obsoleteEntries.Any(entry => contains(snapshot, entry)))
        {
            throw new IOException("An obsolete guard route remained active after reconciliation.");
        }
    }

    private static void ReconcileGuardBookkeepingFromKernel<TSnapshot>(
        Func<TSnapshot> readSnapshot,
        Func<TSnapshot, RouteEntry, bool> contains,
        List<RoutePrefix> trackedGuard,
        HashSet<RoutePrefix> knownGuardPrefixes,
        uint interfaceIndex)
    {
        try
        {
            var snapshot = readSnapshot();
            trackedGuard.Clear();
            foreach (var prefix in knownGuardPrefixes)
            {
                if (contains(snapshot, new RouteEntry(prefix, interfaceIndex)))
                {
                    trackedGuard.Add(prefix);
                }
            }
        }
        catch (IOException)
        {
            trackedGuard.Clear();
        }
    }

    public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
        IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
        ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0)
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
            var gatewayIfIndex = prefix.IsIpv6 ? primaryIpv6InterfaceIndex : primaryIpv4InterfaceIndex;
            if (gateway is null || !seen.Add(prefix) || _guard.Any(prefix.Contains) || engineRoutes.Any(prefix.Contains))
            {
                throw new IOException("Unsafe or unreachable exclusion route.");
            }

            var entry = new RouteEntry(prefix, gatewayIfIndex, gateway);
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
