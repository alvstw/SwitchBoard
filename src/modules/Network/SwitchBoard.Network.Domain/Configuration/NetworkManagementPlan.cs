using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Desired host system-proxy state derived from a validated <see cref="NetworkConfiguration"/>.
/// </summary>
public sealed record SystemProxyPlan
{
    public int? HttpPort { get; }

    public int? SocksPort { get; }

    public IReadOnlyList<string> BypassHosts { get; }

    private SystemProxyPlan(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts)
    {
        HttpPort = httpPort;
        SocksPort = socksPort;
        BypassHosts = bypassHosts;
    }

    internal static SystemProxyPlan Create(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts) =>
        new(httpPort, socksPort, bypassHosts);

    public bool Equals(SystemProxyPlan? other) =>
        other is not null
        && HttpPort == other.HttpPort
        && SocksPort == other.SocksPort
        && DomainTextRules.StringSequenceEquals(BypassHosts, other.BypassHosts);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(HttpPort);
        hash.Add(SocksPort);
        DomainTextRules.AddStringSequenceHash(ref hash, BypassHosts);
        return hash.ToHashCode();
    }
}

/// <summary>
/// Authoritative host network management plan derived once from a validated <see cref="NetworkConfiguration"/>
/// and shared by engine projection and privileged host network reconciliation.
/// </summary>
// SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
// Derives guard tunnel routes, engine split routes, route exclusions, expected engine tunnel address,
// session DNS target, and system proxy settings from a single domain source of truth.
public sealed record NetworkManagementPlan
{
    public TrafficMode TrafficMode { get; }

    public GuardMode EffectiveGuardMode { get; }

    public GuardFaultPolicy GuardFaultPolicy { get; }

    public TimeSpan GuardFaultReleaseTimeout { get; }

    public int GuardFaultReleaseTimeoutSeconds => (int)GuardFaultReleaseTimeout.TotalSeconds;

    public bool GuardIpv6Enabled { get; }

    public IReadOnlyList<NetworkCidr> GuardTunnelRoutes { get; }

    public bool EngineTunnelEnabled { get; }

    public bool EngineAutoRouteEnabled { get; }

    public bool SupervisorManagesEngineSplitRoutes { get; }

    public IReadOnlyList<NetworkCidr> EngineTunnelRoutes { get; }

    public IReadOnlyList<NetworkCidr> EngineRouteExclusions { get; }

    public IReadOnlyList<NetworkCidr> UserRouteExclusions { get; }

    public string? ExpectedEngineTunnelIpv4 { get; }

    public string? SessionDnsTarget { get; }

    public SystemProxyPlan? SystemProxy { get; }

    private NetworkManagementPlan(
        TrafficMode trafficMode,
        GuardMode effectiveGuardMode,
        GuardFaultPolicy guardFaultPolicy,
        TimeSpan guardFaultReleaseTimeout,
        bool guardIpv6Enabled,
        IReadOnlyList<NetworkCidr> guardTunnelRoutes,
        bool engineTunnelEnabled,
        bool engineAutoRouteEnabled,
        bool supervisorManagesEngineSplitRoutes,
        IReadOnlyList<NetworkCidr> engineTunnelRoutes,
        IReadOnlyList<NetworkCidr> engineRouteExclusions,
        IReadOnlyList<NetworkCidr> userRouteExclusions,
        string? expectedEngineTunnelIpv4,
        string? sessionDnsTarget,
        SystemProxyPlan? systemProxy)
    {
        TrafficMode = trafficMode;
        EffectiveGuardMode = effectiveGuardMode;
        GuardFaultPolicy = guardFaultPolicy;
        GuardFaultReleaseTimeout = guardFaultReleaseTimeout;
        GuardIpv6Enabled = guardIpv6Enabled;
        GuardTunnelRoutes = guardTunnelRoutes;
        EngineTunnelEnabled = engineTunnelEnabled;
        EngineAutoRouteEnabled = engineAutoRouteEnabled;
        SupervisorManagesEngineSplitRoutes = supervisorManagesEngineSplitRoutes;
        EngineTunnelRoutes = engineTunnelRoutes;
        EngineRouteExclusions = engineRouteExclusions;
        UserRouteExclusions = userRouteExclusions;
        ExpectedEngineTunnelIpv4 = expectedEngineTunnelIpv4;
        SessionDnsTarget = sessionDnsTarget;
        SystemProxy = systemProxy;
    }

    public static NetworkManagementPlan FromConfiguration(NetworkConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var traffic = configuration.Traffic;
        var basic = configuration.Basic;
        var tunnel = configuration.Tunnel;

        var effectiveGuardMode = traffic.Mode == TrafficMode.Tun ? traffic.GuardMode : GuardMode.Off;
        var guardTunnelActive = effectiveGuardMode == GuardMode.GuardTunnel;
        var guardIpv6Enabled = guardTunnelActive && (basic.Ipv6 || traffic.BlockIpv6WhenEngineIpv6Disabled);
        var engineTunnelEnabled = traffic.Mode == TrafficMode.Tun && tunnel.Enable;
        var engineAutoRouteEnabled = engineTunnelEnabled && !guardTunnelActive && tunnel.AutoRoute;
        var supervisorManagesSplitRoutes = engineTunnelEnabled && guardTunnelActive;

        int? sharedPort = basic.ProxyPort.IsEnabled ? basic.ProxyPort.Value : null;
        var systemProxy = traffic.Mode == TrafficMode.SystemProxy
            ? SystemProxyPlan.Create(
                basic.HttpPort?.Value ?? sharedPort,
                basic.SocksPort?.Value ?? sharedPort,
                traffic.SystemProxyBypassHosts)
            : null;

        return new NetworkManagementPlan(
            trafficMode: traffic.Mode,
            effectiveGuardMode: effectiveGuardMode,
            guardFaultPolicy: traffic.GuardFaultPolicy,
            guardFaultReleaseTimeout: traffic.GuardFaultReleaseTimeout,
            guardIpv6Enabled: guardIpv6Enabled,
            guardTunnelRoutes: configuration.EffectiveGuardTunnelRoutes(),
            engineTunnelEnabled: engineTunnelEnabled,
            engineAutoRouteEnabled: engineAutoRouteEnabled,
            supervisorManagesEngineSplitRoutes: supervisorManagesSplitRoutes,
            engineTunnelRoutes: configuration.EffectiveEngineTunnelRoutes(),
            engineRouteExclusions: configuration.EffectiveRouteExclusions(),
            userRouteExclusions: engineTunnelEnabled ? tunnel.RouteExcludeAddresses : [],
            expectedEngineTunnelIpv4: engineTunnelEnabled ? configuration.Dns.SyntheticIpPool.HostOneIp : null,
            sessionDnsTarget: guardTunnelActive ? configuration.DeriveSessionDnsTarget() : null,
            systemProxy: systemProxy);
    }

    public bool GuardSettingsMatch(NetworkManagementPlan other)
    {
        ArgumentNullException.ThrowIfNull(other);

        return EffectiveGuardMode == other.EffectiveGuardMode
            && GuardFaultPolicy == other.GuardFaultPolicy
            && GuardFaultReleaseTimeout == other.GuardFaultReleaseTimeout
            && GuardIpv6Enabled == other.GuardIpv6Enabled
            && string.Equals(SessionDnsTarget, other.SessionDnsTarget, StringComparison.Ordinal)
            && DomainTextRules.SequenceEquals(GuardTunnelRoutes, other.GuardTunnelRoutes);
    }

    public bool Equals(NetworkManagementPlan? other) =>
        other is not null
        && TrafficMode == other.TrafficMode
        && EffectiveGuardMode == other.EffectiveGuardMode
        && GuardFaultPolicy == other.GuardFaultPolicy
        && GuardFaultReleaseTimeout == other.GuardFaultReleaseTimeout
        && GuardIpv6Enabled == other.GuardIpv6Enabled
        && DomainTextRules.SequenceEquals(GuardTunnelRoutes, other.GuardTunnelRoutes)
        && EngineTunnelEnabled == other.EngineTunnelEnabled
        && EngineAutoRouteEnabled == other.EngineAutoRouteEnabled
        && SupervisorManagesEngineSplitRoutes == other.SupervisorManagesEngineSplitRoutes
        && DomainTextRules.SequenceEquals(EngineTunnelRoutes, other.EngineTunnelRoutes)
        && DomainTextRules.SequenceEquals(EngineRouteExclusions, other.EngineRouteExclusions)
        && DomainTextRules.SequenceEquals(UserRouteExclusions, other.UserRouteExclusions)
        && string.Equals(ExpectedEngineTunnelIpv4, other.ExpectedEngineTunnelIpv4, StringComparison.Ordinal)
        && string.Equals(SessionDnsTarget, other.SessionDnsTarget, StringComparison.Ordinal)
        && Equals(SystemProxy, other.SystemProxy);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(TrafficMode);
        hash.Add(EffectiveGuardMode);
        hash.Add(GuardFaultPolicy);
        hash.Add(GuardFaultReleaseTimeout);
        hash.Add(GuardIpv6Enabled);
        DomainTextRules.AddSequenceHash(ref hash, GuardTunnelRoutes);
        hash.Add(EngineTunnelEnabled);
        hash.Add(EngineAutoRouteEnabled);
        hash.Add(SupervisorManagesEngineSplitRoutes);
        DomainTextRules.AddSequenceHash(ref hash, EngineTunnelRoutes);
        DomainTextRules.AddSequenceHash(ref hash, EngineRouteExclusions);
        DomainTextRules.AddSequenceHash(ref hash, UserRouteExclusions);
        hash.Add(ExpectedEngineTunnelIpv4, StringComparer.Ordinal);
        hash.Add(SessionDnsTarget, StringComparer.Ordinal);
        hash.Add(SystemProxy);
        return hash.ToHashCode();
    }
}
