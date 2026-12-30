using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using static SwitchBoard.Network.Internal.Configuration.CanonicalConfigJsonCodec;

namespace SwitchBoard.Network.Internal.Configuration;

internal sealed record ConfigSnapshot(
    Guid ConfigId, int SchemaVersion, TrafficFields Traffic, BasicFields Basic, ProfileFields Profile,
    TunnelFields Tunnel, DnsFields Dns, SnifferFields Sniffer, ExitFields[] Exits,
    ProxyProviderFields[] ProxyProviders, RuleProviderFields[] RuleProviders, GroupFields[] ProxyGroups,
    RuleFields[] Rules)
{
    internal static ConfigSnapshot Capture(NetworkConfiguration c)
    {
        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // Import must extract subscription URLs into owner-bound secret versions before persistence.
        if (c.ProxyProviders.Any(p => p.RemoteUrl is not null) || c.RuleProviders.Any(p => p.RemoteUrl is not null))
        {
            throw new InvalidDataException("Replace provider URLs with secret references before staging.");
        }

        var traffic = c.Traffic;
        var basic = c.Basic;
        var tunnel = c.Tunnel;
        var dns = c.Dns;
        var filter = dns.FallbackFilter;
        var sniffer = c.Sniffer;
        return new(c.Id.Value, c.SchemaVersion,
            new(traffic.Mode, traffic.GuardMode, traffic.GuardFaultPolicy, traffic.GuardFaultReleaseTimeout,
                traffic.BlockIpv6WhenEngineIpv6Disabled, traffic.SystemProxyBypassHosts.ToArray()),
            new(basic.ProxyPort.Value, basic.HttpPort?.Value, basic.SocksPort?.Value, basic.AllowLan,
                basic.BindAddress.Value, basic.InterfaceName?.Value, basic.Mode, basic.Ipv6, basic.LogLevel,
                basic.UnifiedDelay, basic.TcpConcurrent, basic.KeepAliveIntervalSeconds, basic.GeodataMode,
                basic.GlobalTarget?.Value),
            new(c.Profile.StoreSelected, c.Profile.StoreSyntheticIpMap),
            new(tunnel.Enable, tunnel.Stack, tunnel.AutoRoute, tunnel.AutoRedirect, tunnel.AutoDetectInterface,
                tunnel.StrictRoute, tunnel.Mtu, tunnel.DnsHijack.ToArray(),
                tunnel.RouteAddresses.Select(x => x.Value).ToArray(),
                tunnel.RouteExcludeAddresses.Select(x => x.Value).ToArray(), tunnel.EndpointIndependentNat),
            new(dns.Enable, dns.Listen.Value, dns.Ipv6, dns.ResolutionMode, dns.SyntheticIpPool.Cidr.Value,
                dns.SyntheticIpBypassPatterns.ToArray(), dns.DefaultNameservers.ToArray(),
                dns.ProxyServerNameservers.ToArray(), dns.Nameservers.ToArray(), dns.Fallback.ToArray(),
                new(filter.GeoIp, filter.GeoIpCode, filter.GeoSite.ToArray(),
                    filter.IpCidr.Select(x => x.Value).ToArray(), filter.Domain.ToArray())),
            new(sniffer.Enable, sniffer.ForceDnsMapping, sniffer.ParsePureIp, sniffer.OverrideDestination,
                sniffer.Protocols.OrderBy(pair => pair.Key).Select(pair =>
                    new SniffFields(pair.Key, pair.Value.Ports.ToArray(), pair.Value.OverrideDestination)).ToArray(),
                sniffer.SkipDomains.ToArray(), sniffer.ForceDomains.ToArray()),
            c.Exits.Select(e => new ExitFields(e.Id, e.Name.Value, e.Protocol, e.Server.Value, e.Port.Value,
                e.Udp, e.ExcludeFromAutoProbe, ExitOptionsSnapshot.Capture(e.Options), e.SecretRef?.Value)).ToArray(),
            c.ProxyProviders.Select(p => new ProxyProviderFields(p.Id, p.Name.Value, p.SourceKind,
                p.LocalFilePath?.Value, p.RefreshIntervalSeconds, p.HealthCheckUrl?.Value,
                p.HealthCheckIntervalSeconds, p.HealthCheckLazy, p.RemoteUrlSecretRef?.Value)).ToArray(),
            c.RuleProviders.Select(p => new RuleProviderFields(p.Id, p.Name.Value, p.SourceKind,
                p.LocalFilePath?.Value, p.RefreshIntervalSeconds, p.Behavior, p.Format, p.RemoteUrlSecretRef?.Value)).ToArray(),
            c.ProxyGroups.Select(g => new GroupFields(g.Id, g.Name.Value, g.Kind,
                g.Proxies.Select(x => x.Value).ToArray(), g.UseProviders.Select(x => x.Value).ToArray(),
                g.HealthCheckUrl?.Value, g.HealthCheckIntervalSeconds, g.HealthCheckTimeoutMs, g.Lazy,
                g.LoadBalanceStrategy)).ToArray(),
            c.Rules.Select(RuleFields.Capture).ToArray());
    }

    internal NetworkConfiguration Restore(bool allowLegacyGlobal = false)
    {
        if (Exits.Any(x => x is null) || ProxyProviders.Any(x => x is null) || RuleProviders.Any(x => x is null)
            || ProxyGroups.Any(x => x is null) || Rules.Any(x => x is null) || Sniffer.Protocols.Any(x => x is null)
            || Exits.Length > NetworkLimits.MaxExits || ProxyProviders.Length > NetworkLimits.MaxProxyProviders
            || ProxyGroups.Length > NetworkLimits.MaxProxyGroups || RuleProviders.Length > NetworkLimits.MaxRuleProviders
            || Rules.Length > NetworkLimits.MaxRules
            || Traffic.GuardFaultReleaseTimeout.Ticks % TimeSpan.TicksPerSecond != 0
            || Exits.DistinctBy(x => x.Id).Count() != Exits.Length
            || ProxyProviders.DistinctBy(x => x.Id).Count() != ProxyProviders.Length
            || RuleProviders.DistinctBy(x => x.Id).Count() != RuleProviders.Length
            || ProxyGroups.DistinctBy(x => x.Id).Count() != ProxyGroups.Length)
        {
            throw new InvalidDataException();
        }

        return Require(NetworkConfiguration.Rehydrate(Require(NetworkConfigurationId.Create(Id(ConfigId))), SchemaVersion,
            Require(TrafficSettings.Create(Traffic.Mode, Traffic.GuardMode, Traffic.GuardFaultPolicy,
                Traffic.GuardFaultReleaseTimeout, Traffic.BlockIpv6WhenEngineIpv6Disabled, Traffic.SystemProxyBypassHosts)),
            Basic.Restore(allowLegacyGlobal), Require(EngineProfileSettings.Create(Profile.StoreSelected, Profile.StoreSyntheticIpMap)),
            Tunnel.Restore(), Dns.Restore(), Sniffer.Restore(),
            Exits.Select(e => Require(allowLegacyGlobal
                ? ExitSpec.Rehydrate(Id(e.Id), Require(ProxyName.Create(e.Name)), e.Protocol,
                    Require(HostEndpoint.Create(e.Server)), Require(ListenPort.Create(e.Port)), e.Udp,
                    e.ExcludeFromAutoProbe, ExitOptionsSnapshot.Restore(e.Protocol, e.Options), Secret(e.SecretId))
                : ExitSpec.Create(Id(e.Id), Require(ProxyName.Create(e.Name)), e.Protocol,
                    Require(HostEndpoint.Create(e.Server)), Require(ListenPort.Create(e.Port)), e.Udp,
                    e.ExcludeFromAutoProbe, ExitOptionsSnapshot.Restore(e.Protocol, e.Options), Secret(e.SecretId)))).ToArray(),
            ProxyProviders.Select(p => Require(ProxyProviderSpec.Create(Id(p.Id), Require(ProviderName.Create(p.Name)),
                p.SourceKind, null, Secret(p.SecretId), PathOf(p.LocalFilePath), p.RefreshIntervalSeconds,
                Url(p.HealthCheckUrl), p.HealthCheckIntervalSeconds, p.HealthCheckLazy))).ToArray(),
            RuleProviders.Select(p => Require(RuleProviderSpec.Create(Id(p.Id), Require(ProviderName.Create(p.Name)),
                p.SourceKind, p.Behavior, p.Format, null, Secret(p.SecretId), PathOf(p.LocalFilePath),
                p.RefreshIntervalSeconds))).ToArray(),
            ProxyGroups.Select(g => Require(ProxyGroupSpec.Create(Id(g.Id),
                Require(allowLegacyGlobal ? GroupName.Rehydrate(g.Name) : GroupName.Create(g.Name)),
                g.Kind, g.Proxies.Select(n => Require(ProxyName.Create(n))).ToArray(),
                g.UseProviders.Select(n => Require(ProviderName.Create(n))).ToArray(),
                Url(g.HealthCheckUrl), g.HealthCheckIntervalSeconds, g.HealthCheckTimeoutMs, g.Lazy,
                g.LoadBalanceStrategy))).ToArray(),
            Rules.Select(r => r.Restore()).ToArray(),
            allowLegacyGlobal));
    }

    private static SecretReference? Secret(Guid? id) =>
        id is null ? null : Require(SecretReference.Create(Id(id.Value)));

    private static SafeRelativeFilePath? PathOf(string? path) =>
        path is null ? null : Require(SafeRelativeFilePath.Create(path));

    private static SafeHttpUrl? Url(string? url) => url is null ? null : Require(SafeHttpUrl.Create(url));
}

internal sealed record TrafficFields(TrafficMode Mode, GuardMode GuardMode, GuardFaultPolicy GuardFaultPolicy,
    TimeSpan GuardFaultReleaseTimeout, bool BlockIpv6WhenEngineIpv6Disabled, string[] SystemProxyBypassHosts);

internal sealed record BasicFields(int ProxyPort, int? HttpPort, int? SocksPort, bool AllowLan,
    string BindAddress, string? InterfaceName, RoutingMode Mode, bool Ipv6, EngineLogLevel LogLevel,
    bool UnifiedDelay, bool TcpConcurrent, int KeepAliveIntervalSeconds, bool GeodataMode,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? GlobalTarget = null)
{
    internal BasicEngineSettings Restore(bool allowLegacyGlobal = false)
    {
        var proxyPort = Require(Domain.Configuration.ProxyPort.Create(ProxyPort));
        var httpPort = HttpPort is null ? null : Require(ListenPort.Create(HttpPort.Value));
        var socksPort = SocksPort is null ? null : Require(ListenPort.Create(SocksPort.Value));
        var bind = Require(BindHost.Create(BindAddress));
        var iface = InterfaceName is null ? null : Require(NetworkInterfaceName.Create(InterfaceName));
        var globalTarget = GlobalTarget is null ? null : Require(ProxyName.Create(GlobalTarget));
        return Require(allowLegacyGlobal
            ? BasicEngineSettings.Rehydrate(proxyPort, httpPort, socksPort, AllowLan, bind, iface, Mode, Ipv6,
                LogLevel, UnifiedDelay, TcpConcurrent, KeepAliveIntervalSeconds, GeodataMode, globalTarget)
            : BasicEngineSettings.Create(proxyPort, httpPort, socksPort, AllowLan, bind, iface, Mode, Ipv6,
                LogLevel, UnifiedDelay, TcpConcurrent, KeepAliveIntervalSeconds, GeodataMode, globalTarget));
    }
}

internal sealed record ProfileFields(bool StoreSelected, bool StoreSyntheticIpMap);

internal sealed record TunnelFields(bool Enable, TunnelStack Stack, bool AutoRoute, bool AutoRedirect,
    bool AutoDetectInterface, bool StrictRoute, int Mtu, string[] DnsHijack, string[] RouteAddresses,
    string[] RouteExcludeAddresses, bool EndpointIndependentNat)
{
    internal TunnelSettings Restore() => Require(TunnelSettings.Create(Enable, Stack, AutoRoute, AutoRedirect,
        AutoDetectInterface, StrictRoute, Mtu, DnsHijack,
        RouteAddresses.Select(x => Require(NetworkCidr.Create(x))).ToArray(),
        RouteExcludeAddresses.Select(x => Require(NetworkCidr.Create(x))).ToArray(), EndpointIndependentNat));
}

internal sealed record FilterFields(bool GeoIp, string GeoIpCode, string[] GeoSite, string[] IpCidr, string[] Domain);

internal sealed record DnsFields(bool Enable, string Listen, bool Ipv6, DnsResolutionMode ResolutionMode,
    string SyntheticIpPool, string[] SyntheticIpBypassPatterns, string[] DefaultNameservers,
    string[] ProxyServerNameservers, string[] Nameservers, string[] Fallback, FilterFields FallbackFilter)
{
    internal DnsSettings Restore() => Require(DnsSettings.Create(Enable, Require(LoopbackListenEndpoint.Create(Listen)),
        Ipv6, ResolutionMode, Require(Domain.Configuration.SyntheticIpPool.Create(SyntheticIpPool)),
        SyntheticIpBypassPatterns, DefaultNameservers, ProxyServerNameservers, Nameservers, Fallback,
        Require(DnsFallbackFilterSettings.Create(FallbackFilter.GeoIp, FallbackFilter.GeoIpCode,
            FallbackFilter.GeoSite, FallbackFilter.IpCidr.Select(x => Require(NetworkCidr.Create(x))).ToArray(),
            FallbackFilter.Domain))));
}

internal sealed record SniffFields(SniffProtocol Protocol, string[] Ports, bool? OverrideDestination);

internal sealed record SnifferFields(bool Enable, bool ForceDnsMapping, bool ParsePureIp, bool OverrideDestination,
    SniffFields[] Protocols, string[] SkipDomains, string[] ForceDomains)
{
    internal SnifferSettings Restore() => Require(SnifferSettings.Create(Enable, ForceDnsMapping, ParsePureIp,
        OverrideDestination, Protocols.ToDictionary(p => p.Protocol,
            p => Require(ProtocolSniffRule.Create(p.Ports, p.OverrideDestination))), SkipDomains, ForceDomains));
}

internal sealed record ExitFields(Guid Id, string Name, ExitProtocol Protocol, string Server, int Port,
    bool Udp, bool ExcludeFromAutoProbe, JsonElement Options, Guid? SecretId);

internal sealed record ProxyProviderFields(Guid Id, string Name, ProviderSourceKind SourceKind,
    string? LocalFilePath, int? RefreshIntervalSeconds, string? HealthCheckUrl, int? HealthCheckIntervalSeconds,
    bool HealthCheckLazy, Guid? SecretId);

internal sealed record RuleProviderFields(Guid Id, string Name, ProviderSourceKind SourceKind,
    string? LocalFilePath, int? RefreshIntervalSeconds, RuleSetBehavior Behavior, RuleSetFormat Format, Guid? SecretId);

internal sealed record GroupFields(Guid Id, string Name, ProxyGroupKind Kind, string[] Proxies,
    string[] UseProviders, string? HealthCheckUrl, int? HealthCheckIntervalSeconds, int? HealthCheckTimeoutMs,
    bool Lazy, string? LoadBalanceStrategy);

internal sealed record RuleFields(string Target, MatcherFields Matcher)
{
    internal static RuleFields Capture(RoutingRule rule) => new(rule.Target.Value, rule switch
    {
        LeafRoutingRule leaf => new(leaf.Kind, leaf.Value, leaf.NoResolve, null),
        CompoundRoutingRule compound => new(compound.Operator, null, false,
            compound.Conditions.Select(MatcherFields.Capture).ToArray()),
        _ => throw new InvalidDataException(),
    });

    internal RoutingRule Restore()
    {
        var target = Require(ProxyName.Create(Target));
        return Matcher.Conditions is null
            ? Require(LeafRoutingRule.Create(Matcher.Kind, Matcher.Value, target, Matcher.NoResolve))
            : Require(CompoundRoutingRule.Create(Matcher.Kind, Matcher.RestoreConditions(), target));
    }
}

internal sealed record MatcherFields(RuleKind Kind, string? Value, bool NoResolve, MatcherFields[]? Conditions)
{
    internal static MatcherFields Capture(RuleCondition condition) => condition switch
    {
        LeafRuleCondition leaf => new(leaf.Kind, leaf.Value, leaf.NoResolve, null),
        CompoundRuleCondition compound => new(compound.Operator, null, false,
            compound.Conditions.Select(Capture).ToArray()),
        _ => throw new InvalidDataException(),
    };

    internal RuleCondition[] RestoreConditions()
    {
        if (Conditions is null || Conditions.Any(x => x is null) || NoResolve || Value is not null)
        {
            throw new InvalidDataException();
        }

        return Conditions.Select(m => m.Restore()).ToArray();
    }

    private RuleCondition Restore() => Conditions is null
        ? Require(LeafRuleCondition.Create(Kind, Value, NoResolve))
        : Require(CompoundRuleCondition.Create(Kind, RestoreConditions()));
}
