using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Single authoritative network safety policy verifier shared across canonical domain construction,
/// engine projection verification, and privileged supervisor enforcement.
/// </summary>
// SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-GUARD-ROUTES-DISJOINT
// Both the canonical domain model and the far-side engine configuration verifier evaluate the exact
// same bind-address, loopback DNS listener, session DNS target, and tunnel route disjointness rules.
public static class NetworkPolicyVerifier
{
    public static UnitResult ValidateBindAddress(bool allowLan, BindHost bindAddress)
    {
        ArgumentNullException.ThrowIfNull(bindAddress);

        if (!allowLan && !bindAddress.IsLoopback)
        {
            return new InvalidValueError(
                "BindAddress must be a loopback IP literal when AllowLan is false.",
                nameof(bindAddress));
        }

        return UnitResult.Success();
    }

    public static UnitResult ValidateBindAddress(bool allowLan, string? rawBindAddress)
    {
        var parsed = BindHost.Create(rawBindAddress);
        if (parsed.IsFailure)
        {
            return parsed.Error;
        }

        return ValidateBindAddress(allowLan, parsed.Value);
    }

    // SECURITY INVARIANT: INV-DNS-LOOPBACK
    public static UnitResult ValidateDnsListen(string? rawListen)
    {
        var parsed = LoopbackListenEndpoint.Create(rawListen);
        return parsed.IsFailure ? parsed.Error : UnitResult.Success();
    }

    /// <summary>
    /// Validates that a session DNS target is either loopback <c>127.0.0.1</c> (for mapped-host mode)
    /// or a valid synthetic-IP pool <c>.2</c> host disjoint from <see cref="GuardRoutePolicy.GuardLinkIpv4Cidr"/>.
    /// </summary>
    public static bool IsValidSessionDnsTarget(string? target)
    {
        if (string.IsNullOrEmpty(target))
        {
            return false;
        }

        if (string.Equals(target, "127.0.0.1", StringComparison.Ordinal))
        {
            return true;
        }

        var lastDot = target.LastIndexOf('.');
        if (lastDot <= 0 || !target.EndsWith(".2", StringComparison.Ordinal))
        {
            return false;
        }

        return SyntheticIpPool.Create(target[..lastDot] + ".0/24").TryGetValue(out var pool)
            && string.Equals(pool.SessionDnsIpv4, target, StringComparison.Ordinal);
    }

    /// <summary>
    /// Validates canonical tunnel route geometry and synthetic IP pool coverage for <see cref="NetworkConfiguration"/>.
    /// </summary>
    public static Error? ValidateCanonicalTunnelRoutes(
        TrafficSettings traffic,
        BasicEngineSettings basic,
        TunnelSettings tunnel,
        DnsSettings dns,
        bool guardTunnelActive,
        List<string>? warnings = null)
    {
        ArgumentNullException.ThrowIfNull(traffic);
        ArgumentNullException.ThrowIfNull(basic);
        ArgumentNullException.ThrowIfNull(tunnel);
        ArgumentNullException.ThrowIfNull(dns);

        var guardIpv6Active = guardTunnelActive && (basic.Ipv6 || traffic.BlockIpv6WhenEngineIpv6Disabled);

        if (guardTunnelActive)
        {
            // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
            // Engine tunnel routes must never use zero-network prefixes (0.0.0.0/* or ::/*)
            // and must have strictly longer prefix length than any overlapping active guard route.
            foreach (var route in tunnel.RouteAddresses)
            {
                if (route.IsZeroNetwork)
                {
                    return new GuardRouteCollisionError(route.Value, "0.0.0.0/* or ::/*");
                }

                IReadOnlyList<NetworkCidr> guardRoutes = route.IsIpv4
                    ? GuardRoutePolicy.GuardIpv4Routes
                    : guardIpv6Active
                        ? GuardRoutePolicy.GuardIpv6Routes
                        : [];

                foreach (var guardRoute in guardRoutes)
                {
                    if (route.Overlaps(guardRoute) && route.PrefixLength <= guardRoute.PrefixLength)
                    {
                        return new GuardRouteCollisionError(route.Value, guardRoute.Value);
                    }
                }
            }

            if (warnings is not null)
            {
                foreach (var exclude in tunnel.RouteExcludeAddresses)
                {
                    if (exclude.IsPrivateNonLinkLocal())
                    {
                        warnings.Add(
                            $"Excluding private CIDR '{exclude.Value}' while GuardTunnel is active relies on a DIRECT rule or physical route to reach local subnets.");
                    }
                }
            }

            if (dns.Enable && dns.ResolutionMode == DnsResolutionMode.SyntheticIp)
            {
                var includesIpv4 = tunnel.RouteAddresses.Count > 0
                    ? tunnel.RouteAddresses
                    : GuardRoutePolicy.DefaultEngineIpv4Routes;

                var excludesIpv4 = new List<NetworkCidr>(
                    GuardRoutePolicy.MandatoryExcludeIpv4.Count + tunnel.RouteExcludeAddresses.Count);
                excludesIpv4.AddRange(GuardRoutePolicy.MandatoryExcludeIpv4);
                excludesIpv4.AddRange(tunnel.RouteExcludeAddresses);

                var effectiveIpv4 = CidrAlgebra.SubtractAndNormalizeIpv4(includesIpv4, excludesIpv4);
                if (!CidrAlgebra.Covers(effectiveIpv4, dns.SyntheticIpPool.Cidr))
                {
                    return new SyntheticIpPoolExcludedError(dns.SyntheticIpPool.Cidr.Value);
                }
            }
        }
        else if (traffic.Mode == TrafficMode.Tun
                 && traffic.GuardMode == GuardMode.Off
                 && tunnel.RouteAddresses.Count > 0)
        {
            // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
            // Even when GuardMode is Off, normalized effective routes per family must never coalesce
            // into a zero-network prefix (0.0.0.0/* or ::/*).
            if (FindNormalizedZeroNetwork(tunnel.RouteAddresses, tunnel.RouteExcludeAddresses, ipv6: false) is { } v4Zero)
            {
                return new ZeroNetworkRouteError(v4Zero.Value);
            }

            if (FindNormalizedZeroNetwork(tunnel.RouteAddresses, tunnel.RouteExcludeAddresses, ipv6: true) is { } v6Zero)
            {
                return new ZeroNetworkRouteError(v6Zero.Value);
            }
        }

        return null;
    }

    /// <summary>
    /// Validates far-side compiled engine tunnel policy semantics.
    /// </summary>
    // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG & INV-GUARD-ROUTES-DISJOINT
    public static UnitResult ValidateCompiledTunnelPolicy(
        bool tunnelEnabled,
        bool autoRoute,
        bool tunnelDnsMutationDisabled,
        IReadOnlyList<NetworkCidr> routeAddresses,
        IReadOnlyList<NetworkCidr> routeExcludeAddresses,
        GuardMode? expectedGuardMode)
    {
        ArgumentNullException.ThrowIfNull(routeAddresses);
        ArgumentNullException.ThrowIfNull(routeExcludeAddresses);

        if (!tunnelDnsMutationDisabled)
        {
            return new SecurityViolationError(
                "Engine tunnel configuration must explicitly disable engine-managed DNS mutation.");
        }

        if (expectedGuardMode == GuardMode.GuardTunnel)
        {
            if (!tunnelEnabled)
            {
                return new SecurityViolationError(
                    "Engine tunnel must be enabled when GuardTunnel mode is active.");
            }

            if (autoRoute)
            {
                return new SecurityViolationError(
                    "Engine tunnel auto-route must be false when GuardTunnel mode is active.");
            }

            if (routeAddresses.Count > 0 || routeExcludeAddresses.Count > 0)
            {
                return new SecurityViolationError(
                    "Engine tunnel route lists must be omitted when GuardTunnel mode is active.");
            }

            return UnitResult.Success();
        }

        if (!tunnelEnabled)
        {
            if (autoRoute || routeAddresses.Count > 0 || routeExcludeAddresses.Count > 0)
            {
                return new SecurityViolationError(
                    "Disabled engine tunnel must not enable auto-route or declare tunnel routes.");
            }

            return UnitResult.Success();
        }

        if (autoRoute && routeAddresses.Count == 0)
        {
            return new SecurityViolationError(
                "Engine tunnel with auto-route enabled must declare explicit non-zero route prefixes.");
        }

        if (!autoRoute && (routeAddresses.Count > 0 || routeExcludeAddresses.Count > 0))
        {
            return new SecurityViolationError(
                "Engine tunnel with auto-route disabled must not declare tunnel route lists.");
        }

        if (routeAddresses.Count > 0)
        {
            foreach (var route in routeAddresses)
            {
                if (route.IsZeroNetwork)
                {
                    return new SecurityViolationError(
                        $"Engine tunnel route '{route.Value}' must not use a zero-network prefix.");
                }
            }

            if (FindNormalizedZeroNetwork(routeAddresses, routeExcludeAddresses, ipv6: false) is { } v4Zero)
            {
                return new SecurityViolationError(
                    $"Effective IPv4 engine tunnel routes coalesce into forbidden zero-network prefix '{v4Zero.Value}'.");
            }

            if (FindNormalizedZeroNetwork(routeAddresses, routeExcludeAddresses, ipv6: true) is { } v6Zero)
            {
                return new SecurityViolationError(
                    $"Effective IPv6 engine tunnel routes coalesce into forbidden zero-network prefix '{v6Zero.Value}'.");
            }
        }

        return UnitResult.Success();
    }

    public static NetworkCidr? FindNormalizedZeroNetwork(
        IReadOnlyList<NetworkCidr> includes,
        IReadOnlyList<NetworkCidr> excludes,
        bool ipv6)
    {
        var effective = CidrAlgebra.SubtractAndNormalize(includes, excludes, ipv6);
        foreach (var prefix in effective)
        {
            if (prefix.IsZeroNetwork)
            {
                return prefix;
            }
        }

        return null;
    }
}
