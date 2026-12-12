using System.Collections.Frozen;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Aggregate root representing a fully validated canonical SwitchBoard network configuration.
/// Once constructed, all cross-field, Strategy 2 guard-route, DNS readiness, and DAG invariants hold.
/// </summary>
// SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
// NetworkConfiguration enforces Strategy 2 route disjointness, synthetic IP pool coverage,
// zero-network prefix refusal, guarded DNS readiness, and closed acyclic routing references.
public sealed class NetworkConfiguration
{
    public NetworkConfigurationId Id { get; }

    public int SchemaVersion { get; }

    public TrafficSettings Traffic { get; }

    public BasicEngineSettings Basic { get; }

    public EngineProfileSettings Profile { get; }

    public TunnelSettings Tunnel { get; }

    public DnsSettings Dns { get; }

    public SnifferSettings Sniffer { get; }

    public IReadOnlyList<ExitSpec> Exits { get; }

    public IReadOnlyList<ProxyProviderSpec> ProxyProviders { get; }

    public IReadOnlyList<RuleProviderSpec> RuleProviders { get; }

    public IReadOnlyList<ProxyGroupSpec> ProxyGroups { get; }

    public IReadOnlyList<RoutingRule> Rules { get; }

    public IReadOnlyList<string> Warnings { get; }

    public IReadOnlySet<GeodataKind> RequiredGeodataKinds { get; }

    private NetworkConfiguration(
        NetworkConfigurationId id,
        int schemaVersion,
        TrafficSettings traffic,
        BasicEngineSettings basic,
        EngineProfileSettings profile,
        TunnelSettings tunnel,
        DnsSettings dns,
        SnifferSettings sniffer,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyList<ProxyProviderSpec> proxyProviders,
        IReadOnlyList<RuleProviderSpec> ruleProviders,
        IReadOnlyList<ProxyGroupSpec> proxyGroups,
        IReadOnlyList<RoutingRule> rules,
        IReadOnlyList<string> warnings,
        IReadOnlySet<GeodataKind> requiredGeodataKinds)
    {
        Id = id;
        SchemaVersion = schemaVersion;
        Traffic = traffic;
        Basic = basic;
        Profile = profile;
        Tunnel = tunnel;
        Dns = dns;
        Sniffer = sniffer;
        Exits = exits;
        ProxyProviders = proxyProviders;
        RuleProviders = ruleProviders;
        ProxyGroups = proxyGroups;
        Rules = rules;
        Warnings = warnings;
        RequiredGeodataKinds = requiredGeodataKinds;
    }

    public static Result<NetworkConfiguration> Create(
        TrafficSettings traffic,
        BasicEngineSettings basic,
        EngineProfileSettings profile,
        TunnelSettings tunnel,
        DnsSettings dns,
        SnifferSettings sniffer,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyList<ProxyProviderSpec> proxyProviders,
        IReadOnlyList<RuleProviderSpec> ruleProviders,
        IReadOnlyList<ProxyGroupSpec> proxyGroups,
        IReadOnlyList<RoutingRule> rules,
        TimeProvider clock,
        int schemaVersion = NetworkLimits.CurrentSchemaVersion)
    {
        ArgumentNullException.ThrowIfNull(clock);

        var id = NetworkConfigurationId.New(clock);
        return ValidateAndBuild(
            id,
            schemaVersion,
            traffic,
            basic,
            profile,
            tunnel,
            dns,
            sniffer,
            exits,
            proxyProviders,
            ruleProviders,
            proxyGroups,
            rules);
    }

    public static Result<NetworkConfiguration> Rehydrate(
        NetworkConfigurationId id,
        int schemaVersion,
        TrafficSettings traffic,
        BasicEngineSettings basic,
        EngineProfileSettings profile,
        TunnelSettings tunnel,
        DnsSettings dns,
        SnifferSettings sniffer,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyList<ProxyProviderSpec> proxyProviders,
        IReadOnlyList<RuleProviderSpec> ruleProviders,
        IReadOnlyList<ProxyGroupSpec> proxyGroups,
        IReadOnlyList<RoutingRule> rules)
    {
        if (id.Value == Guid.Empty)
        {
            return new InvalidValueError("NetworkConfigurationId must not be empty.", nameof(id));
        }

        return ValidateAndBuild(
            id,
            schemaVersion,
            traffic,
            basic,
            profile,
            tunnel,
            dns,
            sniffer,
            exits,
            proxyProviders,
            ruleProviders,
            proxyGroups,
            rules);
    }

    public static NetworkConfiguration CreateDefault(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return Create(
            TrafficSettings.CreateDefault(),
            BasicEngineSettings.CreateDefault(),
            EngineProfileSettings.CreateDefault(),
            TunnelSettings.CreateDefault(),
            DnsSettings.CreateDefault(),
            SnifferSettings.CreateDefault(),
            exits: [],
            proxyProviders: [],
            ruleProviders: [],
            proxyGroups: [],
            rules: [],
            clock).Value;
    }

    public NetworkConfigurationValidatedEvent RecordValidated(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return new NetworkConfigurationValidatedEvent(Id, Exits.Count, ProxyGroups.Count, Rules.Count, clock.GetUtcNow());
    }

    public NetworkConfigurationStagedEvent RecordStaged(
        ConfigRevisionNumber revisionNumber,
        ContentDigest compiledDigest,
        NetworkConfiguration? previous,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(revisionNumber);
        ArgumentNullException.ThrowIfNull(compiledDigest);
        ArgumentNullException.ThrowIfNull(clock);

        return new NetworkConfigurationStagedEvent(
            Id,
            revisionNumber,
            compiledDigest,
            RequiresProcessRestart(previous, this),
            clock.GetUtcNow());
    }

    public NetworkConfigurationAppliedEvent RecordApplied(
        ConfigRevisionNumber revisionNumber,
        ContentDigest compiledDigest,
        NetworkConfiguration? previous,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(revisionNumber);
        ArgumentNullException.ThrowIfNull(compiledDigest);
        ArgumentNullException.ThrowIfNull(clock);

        return new NetworkConfigurationAppliedEvent(
            Id,
            revisionNumber,
            compiledDigest,
            RequiresProcessRestart(previous, this),
            clock.GetUtcNow());
    }

    public NetworkConfigurationRolledBackEvent RecordRolledBack(
        ConfigRevisionNumber fromRevision,
        ConfigRevisionNumber toRevision,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(fromRevision);
        ArgumentNullException.ThrowIfNull(toRevision);
        ArgumentNullException.ThrowIfNull(clock);

        return new NetworkConfigurationRolledBackEvent(Id, fromRevision, toRevision, clock.GetUtcNow());
    }

    public string? DeriveSessionDnsTarget() => DeriveSessionDnsTarget(Traffic, Dns);

    public IReadOnlyList<NetworkCidr> EffectiveEngineTunnelRoutes()
    {
        if (Traffic.Mode != TrafficMode.Tun || !Tunnel.Enable)
        {
            return [];
        }

        if (Tunnel.RouteAddresses.Count > 0)
        {
            return Tunnel.RouteAddresses;
        }

        if (!Basic.Ipv6)
        {
            return GuardRoutePolicy.DefaultEngineIpv4Routes;
        }

        var routes = new List<NetworkCidr>(
            GuardRoutePolicy.DefaultEngineIpv4Routes.Count + GuardRoutePolicy.DefaultEngineIpv6Routes.Count);
        routes.AddRange(GuardRoutePolicy.DefaultEngineIpv4Routes);
        routes.AddRange(GuardRoutePolicy.DefaultEngineIpv6Routes);
        return routes;
    }

    public IReadOnlyList<NetworkCidr> EffectiveRouteExclusions()
    {
        if (Traffic.Mode != TrafficMode.Tun || !Tunnel.Enable)
        {
            return [];
        }

        var excludes = new List<NetworkCidr>(
            GuardRoutePolicy.MandatoryExcludeIpv4.Count
            + (Basic.Ipv6 ? GuardRoutePolicy.MandatoryExcludeIpv6.Count : 0)
            + Tunnel.RouteExcludeAddresses.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var cidr in GuardRoutePolicy.MandatoryExcludeIpv4)
        {
            if (seen.Add(cidr.Value))
            {
                excludes.Add(cidr);
            }
        }

        if (Basic.Ipv6)
        {
            foreach (var cidr in GuardRoutePolicy.MandatoryExcludeIpv6)
            {
                if (seen.Add(cidr.Value))
                {
                    excludes.Add(cidr);
                }
            }
        }

        foreach (var cidr in Tunnel.RouteExcludeAddresses)
        {
            if (seen.Add(cidr.Value))
            {
                excludes.Add(cidr);
            }
        }

        return excludes;
    }

    public IReadOnlyList<NetworkCidr> EffectiveGuardTunnelRoutes()
    {
        if (Traffic.Mode != TrafficMode.Tun || Traffic.GuardMode != GuardMode.GuardTunnel)
        {
            return [];
        }

        if (!Basic.Ipv6 && !Traffic.BlockIpv6WhenEngineIpv6Disabled)
        {
            return GuardRoutePolicy.GuardIpv4Routes;
        }

        var routes = new List<NetworkCidr>(
            GuardRoutePolicy.GuardIpv4Routes.Count + GuardRoutePolicy.GuardIpv6Routes.Count);
        routes.AddRange(GuardRoutePolicy.GuardIpv4Routes);
        routes.AddRange(GuardRoutePolicy.GuardIpv6Routes);
        return routes;
    }

    public static bool RequiresProcessRestart(NetworkConfiguration? previous, NetworkConfiguration next)
    {
        ArgumentNullException.ThrowIfNull(next);

        if (previous is null)
        {
            return true;
        }

        if (previous.Traffic.Mode != next.Traffic.Mode
            || previous.Traffic.GuardMode != next.Traffic.GuardMode
            || previous.Traffic.BlockIpv6WhenEngineIpv6Disabled != next.Traffic.BlockIpv6WhenEngineIpv6Disabled)
        {
            return true;
        }

        if (previous.Basic.ProxyPort != next.Basic.ProxyPort
            || previous.Basic.HttpPort != next.Basic.HttpPort
            || previous.Basic.SocksPort != next.Basic.SocksPort
            || previous.Basic.AllowLan != next.Basic.AllowLan
            || previous.Basic.BindAddress != next.Basic.BindAddress
            || previous.Basic.InterfaceName != next.Basic.InterfaceName
            || previous.Basic.Ipv6 != next.Basic.Ipv6)
        {
            return true;
        }

        if (previous.Profile.StoreSelected != next.Profile.StoreSelected
            || previous.Profile.StoreSyntheticIpMap != next.Profile.StoreSyntheticIpMap)
        {
            return true;
        }

        if (previous.Tunnel.Enable != next.Tunnel.Enable
            || previous.Tunnel.Stack != next.Tunnel.Stack
            || previous.Tunnel.AutoRoute != next.Tunnel.AutoRoute
            || previous.Tunnel.AutoRedirect != next.Tunnel.AutoRedirect
            || previous.Tunnel.AutoDetectInterface != next.Tunnel.AutoDetectInterface
            || previous.Tunnel.StrictRoute != next.Tunnel.StrictRoute
            || previous.Tunnel.Mtu != next.Tunnel.Mtu
            || previous.Tunnel.EndpointIndependentNat != next.Tunnel.EndpointIndependentNat
            || !DomainTextRules.StringSequenceEquals(previous.Tunnel.DnsHijack, next.Tunnel.DnsHijack)
            || !DomainTextRules.SequenceEquals(previous.Tunnel.RouteAddresses, next.Tunnel.RouteAddresses)
            || !DomainTextRules.SequenceEquals(previous.Tunnel.RouteExcludeAddresses, next.Tunnel.RouteExcludeAddresses))
        {
            return true;
        }

        if (previous.Dns.Enable != next.Dns.Enable
            || previous.Dns.Ipv6 != next.Dns.Ipv6
            || previous.Dns.Listen != next.Dns.Listen
            || previous.Dns.ResolutionMode != next.Dns.ResolutionMode
            || previous.Dns.SyntheticIpPool != next.Dns.SyntheticIpPool)
        {
            return true;
        }

        return false;
    }

    private static Result<NetworkConfiguration> ValidateAndBuild(
        NetworkConfigurationId id,
        int schemaVersion,
        TrafficSettings traffic,
        BasicEngineSettings basic,
        EngineProfileSettings profile,
        TunnelSettings tunnel,
        DnsSettings dns,
        SnifferSettings sniffer,
        IReadOnlyList<ExitSpec> exits,
        IReadOnlyList<ProxyProviderSpec> proxyProviders,
        IReadOnlyList<RuleProviderSpec> ruleProviders,
        IReadOnlyList<ProxyGroupSpec> proxyGroups,
        IReadOnlyList<RoutingRule> rules)
    {
        ArgumentNullException.ThrowIfNull(traffic);
        ArgumentNullException.ThrowIfNull(basic);
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(tunnel);
        ArgumentNullException.ThrowIfNull(dns);
        ArgumentNullException.ThrowIfNull(sniffer);
        ArgumentNullException.ThrowIfNull(exits);
        ArgumentNullException.ThrowIfNull(proxyProviders);
        ArgumentNullException.ThrowIfNull(ruleProviders);
        ArgumentNullException.ThrowIfNull(proxyGroups);
        ArgumentNullException.ThrowIfNull(rules);

        if (schemaVersion != NetworkLimits.CurrentSchemaVersion)
        {
            return new UnsupportedSchemaVersionError(schemaVersion, NetworkLimits.CurrentSchemaVersion);
        }

        // 1. SystemProxy listener presence.
        if (traffic.Mode == TrafficMode.SystemProxy
            && !basic.ProxyPort.IsEnabled
            && basic.HttpPort is null
            && basic.SocksPort is null)
        {
            return new SystemProxyListenerRequiredError();
        }

        // 2. Tunnel & GuardTunnel DNS readiness.
        if (traffic.Mode == TrafficMode.Tun && !tunnel.Enable)
        {
            return new TunnelRequiredError();
        }

        var warnings = new List<string>();
        if (basic.InterfaceName is not null && tunnel.AutoDetectInterface)
        {
            warnings.Add(
                "Setting Basic.InterfaceName alongside Tunnel.AutoDetectInterface pins outbound sockets and overrides automatic interface switching.");
        }

        if (tunnel.AutoRedirect)
        {
            warnings.Add("Tunnel.AutoRedirect has no effect on macOS.");
        }

        var guardTunnelActive = traffic.Mode == TrafficMode.Tun && traffic.GuardMode == GuardMode.GuardTunnel;
        if (guardTunnelActive)
        {
            // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
            // Guarded tunnel mode requires enabled DNS with a derivable session DNS target.
            if (!dns.Enable)
            {
                return new GuardRequiresDnsError();
            }

            if (DeriveSessionDnsTarget(traffic, dns) is null)
            {
                return new GuardUnusableDnsTargetError(dns.ResolutionMode, dns.Listen.Value);
            }
        }

        // 3. Strategy 2 guard-route disjointness and zero-network prefix refusal.
        if (ValidateTunnelRoutes(traffic, basic, tunnel, dns, guardTunnelActive, warnings) is { } routeError)
        {
            return routeError;
        }

        // 4. Collection caps and defensive copies.
        if (exits.Count > NetworkLimits.MaxExits)
        {
            return new CollectionCapExceededError("exits", exits.Count, NetworkLimits.MaxExits);
        }

        if (proxyProviders.Count > NetworkLimits.MaxProxyProviders)
        {
            return new CollectionCapExceededError("proxyProviders", proxyProviders.Count, NetworkLimits.MaxProxyProviders);
        }

        if (ruleProviders.Count > NetworkLimits.MaxRuleProviders)
        {
            return new CollectionCapExceededError("ruleProviders", ruleProviders.Count, NetworkLimits.MaxRuleProviders);
        }

        if (proxyGroups.Count > NetworkLimits.MaxProxyGroups)
        {
            return new CollectionCapExceededError("proxyGroups", proxyGroups.Count, NetworkLimits.MaxProxyGroups);
        }

        if (rules.Count > NetworkLimits.MaxRules)
        {
            return new CollectionCapExceededError("rules", rules.Count, NetworkLimits.MaxRules);
        }

        var exitsCopy = new ExitSpec[exits.Count];
        var exitNames = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < exits.Count; i++)
        {
            var exit = exits[i];
            if (exit is null)
            {
                return new InvalidValueError($"Exit at index {i} must not be null.", nameof(exits));
            }

            if (!exitNames.Add(exit.Name.Value))
            {
                return new DuplicateConfigurationNameError("exit", exit.Name.Value);
            }

            exitsCopy[i] = exit;
        }

        var proxyProvidersCopy = new ProxyProviderSpec[proxyProviders.Count];
        var proxyProviderNames = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < proxyProviders.Count; i++)
        {
            var provider = proxyProviders[i];
            if (provider is null)
            {
                return new InvalidValueError($"ProxyProvider at index {i} must not be null.", nameof(proxyProviders));
            }

            if (!proxyProviderNames.Add(provider.Name.Value))
            {
                return new DuplicateConfigurationNameError("proxyProvider", provider.Name.Value);
            }

            proxyProvidersCopy[i] = provider;
        }

        var ruleProvidersCopy = new RuleProviderSpec[ruleProviders.Count];
        var ruleProviderNames = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < ruleProviders.Count; i++)
        {
            var provider = ruleProviders[i];
            if (provider is null)
            {
                return new InvalidValueError($"RuleProvider at index {i} must not be null.", nameof(ruleProviders));
            }

            if (!ruleProviderNames.Add(provider.Name.Value))
            {
                return new DuplicateConfigurationNameError("ruleProvider", provider.Name.Value);
            }

            ruleProvidersCopy[i] = provider;
        }

        var proxyGroupsCopy = new ProxyGroupSpec[proxyGroups.Count];
        var groupNames = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < proxyGroups.Count; i++)
        {
            var group = proxyGroups[i];
            if (group is null)
            {
                return new InvalidValueError($"ProxyGroup at index {i} must not be null.", nameof(proxyGroups));
            }

            if (exitNames.Contains(group.Name.Value))
            {
                return new ProxyNameCollisionError(group.Name.Value);
            }

            if (!groupNames.Add(group.Name.Value))
            {
                return new DuplicateConfigurationNameError("proxyGroup", group.Name.Value);
            }

            proxyGroupsCopy[i] = group;
        }

        // Validate proxy group member/provider references and build DAG adjacency list.
        var adjacency = new Dictionary<string, List<string>>(proxyGroupsCopy.Length, StringComparer.Ordinal);
        foreach (var group in proxyGroupsCopy)
        {
            var deps = new List<string>();
            foreach (var member in group.Proxies)
            {
                if (string.Equals(member.Value, group.Name.Value, StringComparison.Ordinal))
                {
                    return new ProxyGroupSelfReferenceError(group.Name);
                }

                if (!IsValidTarget(member.Value, exitNames, groupNames))
                {
                    return new DanglingProxyTargetError($"proxyGroup '{group.Name}'", member.Value);
                }

                if (groupNames.Contains(member.Value))
                {
                    deps.Add(member.Value);
                }
            }

            foreach (var provider in group.UseProviders)
            {
                if (!proxyProviderNames.Contains(provider.Value))
                {
                    return new DanglingProviderReferenceError($"proxyGroup '{group.Name}'", provider.Value);
                }
            }

            adjacency[group.Name.Value] = deps;
        }

        if (DetectGroupCycle(adjacency) is { } cycleNode)
        {
            return new ProxyGroupCycleError(cycleNode);
        }

        // Validate DNS egress #GroupName tags against resolved exits/groups/built-ins.
        if (ValidateDnsEgressTags(dns.Nameservers, exitNames, groupNames) is { } nsTagError)
        {
            return nsTagError;
        }

        if (ValidateDnsEgressTags(dns.Fallback, exitNames, groupNames) is { } fbTagError)
        {
            return fbTagError;
        }

        // Validate rules, rule targets, RuleSet provider references, and unreachable-after-Match warnings.
        var rulesCopy = new RoutingRule[rules.Count];
        var seenMatch = false;
        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (rule is null)
            {
                return new InvalidValueError($"Rule at index {i} must not be null.", nameof(rules));
            }

            if (seenMatch)
            {
                warnings.Add($"Rule at index {i} is unreachable after an earlier MATCH rule.");
            }

            if (!IsValidTarget(rule.Target.Value, exitNames, groupNames))
            {
                return new DanglingProxyTargetError($"rules[{i}]", rule.Target.Value);
            }

            switch (rule)
            {
                case LeafRoutingRule leaf:
                    if (leaf.Kind == RuleKind.Match)
                    {
                        seenMatch = true;
                    }
                    else if (leaf.Kind == RuleKind.RuleSet && !ruleProviderNames.Contains(leaf.Value!))
                    {
                        return new DanglingProviderReferenceError($"rules[{i}]", leaf.Value!);
                    }

                    break;

                case CompoundRoutingRule compound:
                    if (ValidateCompoundRuleProviders(compound.Conditions, ruleProviderNames, $"rules[{i}]") is { } refErr)
                    {
                        return refErr;
                    }

                    break;
            }

            rulesCopy[i] = rule;
        }

        var requiredGeodata = ComputeRequiredGeodataKinds(basic, dns, rulesCopy);

        return new NetworkConfiguration(
            id,
            schemaVersion,
            traffic,
            basic,
            profile,
            tunnel,
            dns,
            sniffer,
            exitsCopy,
            proxyProvidersCopy,
            ruleProvidersCopy,
            proxyGroupsCopy,
            rulesCopy,
            warnings,
            requiredGeodata);
    }

    private static Error? ValidateTunnelRoutes(
        TrafficSettings traffic,
        BasicEngineSettings basic,
        TunnelSettings tunnel,
        DnsSettings dns,
        bool guardTunnelActive,
        List<string> warnings)
    {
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

            foreach (var exclude in tunnel.RouteExcludeAddresses)
            {
                if (exclude.IsPrivateNonLinkLocal())
                {
                    warnings.Add(
                        $"Excluding private CIDR '{exclude.Value}' while GuardTunnel is active relies on a DIRECT rule or physical route to reach local subnets.");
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

    private static NetworkCidr? FindNormalizedZeroNetwork(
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

    private static string? DeriveSessionDnsTarget(TrafficSettings traffic, DnsSettings dns)
    {
        if (traffic.Mode != TrafficMode.Tun || !dns.Enable)
        {
            return null;
        }

        if (dns.ResolutionMode == DnsResolutionMode.SyntheticIp)
        {
            return dns.SyntheticIpPool.SessionDnsIpv4;
        }

        if (dns.ResolutionMode == DnsResolutionMode.MappedHost
            && string.Equals(dns.Listen.Value, "127.0.0.1:53", StringComparison.Ordinal))
        {
            return "127.0.0.1";
        }

        return null;
    }

    private static bool IsValidTarget(string target, HashSet<string> exitNames, HashSet<string> groupNames) =>
        string.Equals(target, ProxyName.Direct.Value, StringComparison.OrdinalIgnoreCase)
        || string.Equals(target, ProxyName.Reject.Value, StringComparison.OrdinalIgnoreCase)
        || groupNames.Contains(target)
        || exitNames.Contains(target);

    private static string? DetectGroupCycle(Dictionary<string, List<string>> adjacency)
    {
        // 0 = unvisited, 1 = visiting, 2 = visited
        var state = new Dictionary<string, int>(adjacency.Count, StringComparer.Ordinal);
        foreach (var node in adjacency.Keys)
        {
            if (state.GetValueOrDefault(node) != 0)
            {
                continue;
            }

            if (HasCycleDfs(node, adjacency, state, out var cycleNode))
            {
                return cycleNode;
            }
        }

        return null;
    }

    private static bool HasCycleDfs(
        string node,
        Dictionary<string, List<string>> adjacency,
        Dictionary<string, int> state,
        out string cycleNode)
    {
        state[node] = 1;
        if (adjacency.TryGetValue(node, out var neighbors))
        {
            foreach (var neighbor in neighbors)
            {
                var neighborState = state.GetValueOrDefault(neighbor);
                if (neighborState == 1)
                {
                    cycleNode = neighbor;
                    return true;
                }

                if (neighborState == 0 && HasCycleDfs(neighbor, adjacency, state, out cycleNode))
                {
                    return true;
                }
            }
        }

        state[node] = 2;
        cycleNode = string.Empty;
        return false;
    }

    private static Error? ValidateDnsEgressTags(
        IReadOnlyList<string> resolvers,
        HashSet<string> exitNames,
        HashSet<string> groupNames)
    {
        foreach (var resolver in resolvers)
        {
            if (DomainTextRules.TryExtractResolverHost(resolver, out _, out var egressTag)
                && egressTag is not null
                && !IsValidTarget(egressTag, exitNames, groupNames))
            {
                return new DanglingDnsEgressTagError(egressTag);
            }
        }

        return null;
    }

    private static Error? ValidateCompoundRuleProviders(
        IReadOnlyList<RuleCondition> conditions,
        HashSet<string> ruleProviderNames,
        string source)
    {
        foreach (var condition in conditions)
        {
            switch (condition)
            {
                case LeafRuleCondition leaf when leaf.Kind == RuleKind.RuleSet:
                    if (!ruleProviderNames.Contains(leaf.Value))
                    {
                        return new DanglingProviderReferenceError(source, leaf.Value);
                    }

                    break;

                case CompoundRuleCondition nested:
                    if (ValidateCompoundRuleProviders(nested.Conditions, ruleProviderNames, source) is { } err)
                    {
                        return err;
                    }

                    break;
            }
        }

        return null;
    }

    private static IReadOnlySet<GeodataKind> ComputeRequiredGeodataKinds(
        BasicEngineSettings basic,
        DnsSettings dns,
        IReadOnlyList<RoutingRule> rules)
    {
        var needsGeoIp = dns.FallbackFilter.GeoIp;
        var needsGeoSite = dns.FallbackFilter.GeoSite.Count > 0;

        foreach (var rule in rules)
        {
            switch (rule)
            {
                case LeafRoutingRule leaf:
                    if (leaf.Kind == RuleKind.GeoIp)
                    {
                        needsGeoIp = true;
                    }
                    else if (leaf.Kind == RuleKind.GeoSite)
                    {
                        needsGeoSite = true;
                    }

                    break;

                case CompoundRoutingRule compound:
                    CollectGeodataFromConditions(compound.Conditions, ref needsGeoIp, ref needsGeoSite);
                    break;
            }

            if (needsGeoIp && needsGeoSite)
            {
                break;
            }
        }

        if (!needsGeoIp && !needsGeoSite)
        {
            return FrozenSet<GeodataKind>.Empty;
        }

        var required = new HashSet<GeodataKind>(2);
        if (needsGeoIp && basic.GeodataMode)
        {
            required.Add(GeodataKind.GeoIp);
        }

        if (needsGeoSite)
        {
            required.Add(GeodataKind.GeoSite);
        }

        if (needsGeoIp && !basic.GeodataMode)
        {
            required.Add(GeodataKind.CountryMmdb);
        }

        return required.ToFrozenSet();
    }

    private static void CollectGeodataFromConditions(
        IReadOnlyList<RuleCondition> conditions,
        ref bool needsGeoIp,
        ref bool needsGeoSite)
    {
        foreach (var condition in conditions)
        {
            switch (condition)
            {
                case LeafRuleCondition leaf:
                    if (leaf.Kind == RuleKind.GeoIp)
                    {
                        needsGeoIp = true;
                    }
                    else if (leaf.Kind == RuleKind.GeoSite)
                    {
                        needsGeoSite = true;
                    }

                    break;

                case CompoundRuleCondition nested:
                    CollectGeodataFromConditions(nested.Conditions, ref needsGeoIp, ref needsGeoSite);
                    break;
            }

            if (needsGeoIp && needsGeoSite)
            {
                return;
            }
        }
    }
}
