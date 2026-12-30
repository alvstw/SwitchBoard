using System.Collections.Frozen;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

file static class LoopbackBypass
{
    // SECURITY INVARIANT: INV-DNS-LOOPBACK
    // Custom lists cannot strip loopback control access. The proxy must bypass 127.0.0.1, ::1,
    // localhost and *.localhost, and neither hostname pattern may resolve to a synthetic address.
    public static Result<IReadOnlyList<string>> ValidateAndMerge(
        IReadOnlyList<string> entries,
        IReadOnlyList<string> mandatory,
        int limit,
        string collectionName,
        string entryName,
        string parameterName)
    {
        var count = entries.Count;
        var missing = new HashSet<string>(mandatory, StringComparer.OrdinalIgnoreCase);
        var merged = new List<string>(Math.Min(count, limit) + mandatory.Count);
        for (var i = 0; i < count; i++)
        {
            var entry = entries[i];
            if (!DomainTextRules.IsBoundedVisibleText(entry, NetworkLimits.MaxHostLength))
            {
                return new InvalidValueError(
                    $"{entryName} at index {i} must be 1..{NetworkLimits.MaxHostLength} non-control characters.",
                    parameterName);
            }

            missing.Remove(entry);
            // Validate even oversized lists without copying an unbounded number of entries.
            if (count <= limit)
            {
                merged.Add(entry);
            }
        }

        var mergedCount = int.CreateSaturating((long)count + missing.Count);
        if (mergedCount > limit)
        {
            return new CollectionCapExceededError(collectionName, mergedCount, limit);
        }

        merged.AddRange(mandatory.Where(missing.Contains));
        return Result.Success<IReadOnlyList<string>>(merged.AsReadOnly());
    }
}

public sealed record TrafficSettings
{
    public TrafficMode Mode { get; }

    public GuardMode GuardMode { get; }

    public GuardFaultPolicy GuardFaultPolicy { get; }

    public TimeSpan GuardFaultReleaseTimeout { get; }

    public bool BlockIpv6WhenEngineIpv6Disabled { get; }

    public IReadOnlyList<string> SystemProxyBypassHosts { get; }

    private TrafficSettings(
        TrafficMode mode,
        GuardMode guardMode,
        GuardFaultPolicy guardFaultPolicy,
        TimeSpan guardFaultReleaseTimeout,
        bool blockIpv6WhenEngineIpv6Disabled,
        IReadOnlyList<string> systemProxyBypassHosts)
    {
        Mode = mode;
        GuardMode = guardMode;
        GuardFaultPolicy = guardFaultPolicy;
        GuardFaultReleaseTimeout = guardFaultReleaseTimeout;
        BlockIpv6WhenEngineIpv6Disabled = blockIpv6WhenEngineIpv6Disabled;
        SystemProxyBypassHosts = systemProxyBypassHosts;
    }

    public static Result<TrafficSettings> Create(
        TrafficMode mode,
        GuardMode guardMode,
        GuardFaultPolicy guardFaultPolicy,
        TimeSpan guardFaultReleaseTimeout,
        bool blockIpv6WhenEngineIpv6Disabled,
        IReadOnlyList<string>? systemProxyBypassHosts = null)
    {
        if (!Enum.IsDefined(mode))
        {
            return new InvalidValueError("Unsupported traffic mode.", nameof(mode));
        }

        if (guardMode is not (GuardMode.Off or GuardMode.GuardTunnel))
        {
            return new InvalidValueError("GuardMode must be Off or GuardTunnel.", nameof(guardMode));
        }

        if (!Enum.IsDefined(guardFaultPolicy))
        {
            return new InvalidValueError("Unsupported guard fault policy.", nameof(guardFaultPolicy));
        }

        if (guardFaultReleaseTimeout < TimeSpan.FromSeconds(5)
            || guardFaultReleaseTimeout > TimeSpan.FromSeconds(3600))
        {
            return new InvalidValueError(
                "GuardFaultReleaseTimeout must be between 5 seconds and 3600 seconds.",
                nameof(guardFaultReleaseTimeout));
        }

        var bypassCopy = GuardRoutePolicy.DefaultBypassHosts;
        if (systemProxyBypassHosts is not null)
        {
            var bypassResult = LoopbackBypass.ValidateAndMerge(
                systemProxyBypassHosts,
                GuardRoutePolicy.MandatoryBypassHosts,
                NetworkLimits.MaxBypassHosts,
                "traffic.systemProxyBypassHosts",
                "Bypass host",
                nameof(systemProxyBypassHosts));
            if (bypassResult.IsFailure)
            {
                return bypassResult.Error;
            }

            bypassCopy = bypassResult.Value;
        }

        return new TrafficSettings(
            mode,
            guardMode,
            guardFaultPolicy,
            guardFaultReleaseTimeout,
            blockIpv6WhenEngineIpv6Disabled,
            bypassCopy);
    }

    public static TrafficSettings CreateDefault() => new(
        TrafficMode.Tun,
        GuardMode.GuardTunnel,
        GuardFaultPolicy.HoldUntilUnseal,
        TimeSpan.FromSeconds(30),
        blockIpv6WhenEngineIpv6Disabled: true,
        GuardRoutePolicy.DefaultBypassHosts);

    public bool Equals(TrafficSettings? other) =>
        other is not null
        && Mode == other.Mode
        && GuardMode == other.GuardMode
        && GuardFaultPolicy == other.GuardFaultPolicy
        && GuardFaultReleaseTimeout == other.GuardFaultReleaseTimeout
        && BlockIpv6WhenEngineIpv6Disabled == other.BlockIpv6WhenEngineIpv6Disabled
        && DomainTextRules.StringSequenceEquals(SystemProxyBypassHosts, other.SystemProxyBypassHosts);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Mode);
        hash.Add(GuardMode);
        hash.Add(GuardFaultPolicy);
        hash.Add(GuardFaultReleaseTimeout);
        hash.Add(BlockIpv6WhenEngineIpv6Disabled);
        DomainTextRules.AddStringSequenceHash(ref hash, SystemProxyBypassHosts);
        return hash.ToHashCode();
    }
}

public sealed record BasicEngineSettings
{
    public ProxyPort ProxyPort { get; }

    public ListenPort? HttpPort { get; }

    public ListenPort? SocksPort { get; }

    public bool AllowLan { get; }

    public BindHost BindAddress { get; }

    public NetworkInterfaceName? InterfaceName { get; }

    public RoutingMode Mode { get; }

    public ProxyName? GlobalTarget { get; }

    public bool Ipv6 { get; }

    public EngineLogLevel LogLevel { get; }

    public bool UnifiedDelay { get; }

    public bool TcpConcurrent { get; }

    public int KeepAliveIntervalSeconds { get; }

    public bool GeodataMode { get; }

    private BasicEngineSettings(
        ProxyPort proxyPort,
        ListenPort? httpPort,
        ListenPort? socksPort,
        bool allowLan,
        BindHost bindAddress,
        NetworkInterfaceName? interfaceName,
        RoutingMode mode,
        bool ipv6,
        EngineLogLevel logLevel,
        bool unifiedDelay,
        bool tcpConcurrent,
        int keepAliveIntervalSeconds,
        bool geodataMode,
        ProxyName? globalTarget)
    {
        ProxyPort = proxyPort;
        HttpPort = httpPort;
        SocksPort = socksPort;
        AllowLan = allowLan;
        BindAddress = bindAddress;
        InterfaceName = interfaceName;
        Mode = mode;
        GlobalTarget = globalTarget;
        Ipv6 = ipv6;
        LogLevel = logLevel;
        UnifiedDelay = unifiedDelay;
        TcpConcurrent = tcpConcurrent;
        KeepAliveIntervalSeconds = keepAliveIntervalSeconds;
        GeodataMode = geodataMode;
    }

    public static Result<BasicEngineSettings> Create(
        ProxyPort proxyPort,
        ListenPort? httpPort,
        ListenPort? socksPort,
        bool allowLan,
        BindHost bindAddress,
        NetworkInterfaceName? interfaceName,
        RoutingMode mode,
        bool ipv6,
        EngineLogLevel logLevel,
        bool unifiedDelay,
        bool tcpConcurrent,
        int keepAliveIntervalSeconds,
        bool geodataMode,
        ProxyName? globalTarget = null) =>
        ValidateAndBuild(
            proxyPort, httpPort, socksPort, allowLan, bindAddress, interfaceName, mode, ipv6, logLevel,
            unifiedDelay, tcpConcurrent, keepAliveIntervalSeconds, geodataMode, globalTarget, allowLegacyGlobal: false);

    public static Result<BasicEngineSettings> Rehydrate(
        ProxyPort proxyPort,
        ListenPort? httpPort,
        ListenPort? socksPort,
        bool allowLan,
        BindHost bindAddress,
        NetworkInterfaceName? interfaceName,
        RoutingMode mode,
        bool ipv6,
        EngineLogLevel logLevel,
        bool unifiedDelay,
        bool tcpConcurrent,
        int keepAliveIntervalSeconds,
        bool geodataMode,
        ProxyName? globalTarget = null) =>
        ValidateAndBuild(
            proxyPort, httpPort, socksPort, allowLan, bindAddress, interfaceName, mode, ipv6, logLevel,
            unifiedDelay, tcpConcurrent, keepAliveIntervalSeconds, geodataMode, globalTarget, allowLegacyGlobal: true);

    private static Result<BasicEngineSettings> ValidateAndBuild(
        ProxyPort proxyPort,
        ListenPort? httpPort,
        ListenPort? socksPort,
        bool allowLan,
        BindHost bindAddress,
        NetworkInterfaceName? interfaceName,
        RoutingMode mode,
        bool ipv6,
        EngineLogLevel logLevel,
        bool unifiedDelay,
        bool tcpConcurrent,
        int keepAliveIntervalSeconds,
        bool geodataMode,
        ProxyName? globalTarget,
        bool allowLegacyGlobal)
    {
        ArgumentNullException.ThrowIfNull(proxyPort);
        ArgumentNullException.ThrowIfNull(bindAddress);

        if (httpPort is not null)
        {
            if (proxyPort.IsEnabled && httpPort.Value == proxyPort.Value)
            {
                return new PortCollisionError(nameof(httpPort), httpPort.Value);
            }

            if (socksPort is not null && httpPort.Value == socksPort.Value)
            {
                return new PortCollisionError(nameof(httpPort), httpPort.Value);
            }
        }

        if (socksPort is not null && proxyPort.IsEnabled && socksPort.Value == proxyPort.Value)
        {
            return new PortCollisionError(nameof(socksPort), socksPort.Value);
        }

        if (NetworkPolicyVerifier.ValidateBindAddress(allowLan, bindAddress).TryGetError(out var bindError))
        {
            return bindError;
        }

        if (!Enum.IsDefined(mode))
        {
            return new InvalidValueError("Unsupported routing mode.", nameof(mode));
        }

        if (globalTarget is not null && globalTarget.IsReservedBuiltInName)
        {
            return new GlobalTargetNotAllowedError(globalTarget.Value);
        }

        if (!allowLegacyGlobal && mode == RoutingMode.Global && globalTarget is null)
        {
            return new GlobalTargetRequiredError();
        }

        if (!Enum.IsDefined(logLevel))
        {
            return new InvalidValueError("Unsupported engine log level.", nameof(logLevel));
        }

        if (keepAliveIntervalSeconds is < 5 or > 600)
        {
            return new InvalidValueError(
                "KeepAliveIntervalSeconds must be between 5 and 600.",
                nameof(keepAliveIntervalSeconds));
        }

        return new BasicEngineSettings(
            proxyPort,
            httpPort,
            socksPort,
            allowLan,
            bindAddress,
            interfaceName,
            mode,
            ipv6,
            logLevel,
            unifiedDelay,
            tcpConcurrent,
            keepAliveIntervalSeconds,
            geodataMode,
            globalTarget);
    }

    public static BasicEngineSettings CreateDefault() => new(
        ProxyPort.Default,
        httpPort: null,
        socksPort: null,
        allowLan: false,
        BindHost.Loopback,
        interfaceName: null,
        RoutingMode.Rule,
        ipv6: false,
        EngineLogLevel.Info,
        unifiedDelay: true,
        tcpConcurrent: true,
        keepAliveIntervalSeconds: 30,
        geodataMode: false,
        globalTarget: null);
}

public sealed record EngineProfileSettings
{
    public bool StoreSelected { get; }

    public bool StoreSyntheticIpMap { get; }

    private EngineProfileSettings(bool storeSelected, bool storeSyntheticIpMap)
    {
        StoreSelected = storeSelected;
        StoreSyntheticIpMap = storeSyntheticIpMap;
    }

    public static Result<EngineProfileSettings> Create(
        bool storeSelected = true,
        bool storeSyntheticIpMap = true) =>
        new EngineProfileSettings(storeSelected, storeSyntheticIpMap);

    public static EngineProfileSettings CreateDefault() => new(storeSelected: true, storeSyntheticIpMap: true);
}

public sealed record TunnelSettings
{
    public bool Enable { get; }

    public TunnelStack Stack { get; }

    public bool AutoRoute { get; }

    public bool AutoRedirect { get; }

    public bool AutoDetectInterface { get; }

    public bool StrictRoute { get; }

    public int Mtu { get; }

    public IReadOnlyList<string> DnsHijack { get; }

    public IReadOnlyList<NetworkCidr> RouteAddresses { get; }

    public IReadOnlyList<NetworkCidr> RouteExcludeAddresses { get; }

    public bool EndpointIndependentNat { get; }

    private TunnelSettings(
        bool enable,
        TunnelStack stack,
        bool autoRoute,
        bool autoRedirect,
        bool autoDetectInterface,
        bool strictRoute,
        int mtu,
        IReadOnlyList<string> dnsHijack,
        IReadOnlyList<NetworkCidr> routeAddresses,
        IReadOnlyList<NetworkCidr> routeExcludeAddresses,
        bool endpointIndependentNat)
    {
        Enable = enable;
        Stack = stack;
        AutoRoute = autoRoute;
        AutoRedirect = autoRedirect;
        AutoDetectInterface = autoDetectInterface;
        StrictRoute = strictRoute;
        Mtu = mtu;
        DnsHijack = dnsHijack;
        RouteAddresses = routeAddresses;
        RouteExcludeAddresses = routeExcludeAddresses;
        EndpointIndependentNat = endpointIndependentNat;
    }

    public static Result<TunnelSettings> Create(
        bool enable,
        TunnelStack stack,
        bool autoRoute,
        bool autoRedirect,
        bool autoDetectInterface,
        bool strictRoute,
        int mtu,
        IReadOnlyList<string>? dnsHijack = null,
        IReadOnlyList<NetworkCidr>? routeAddresses = null,
        IReadOnlyList<NetworkCidr>? routeExcludeAddresses = null,
        bool endpointIndependentNat = false)
    {
        if (!Enum.IsDefined(stack))
        {
            return new InvalidValueError("Unsupported tunnel stack.", nameof(stack));
        }

        if (mtu is < 1280 or > 9000)
        {
            return new InvalidValueError("Tunnel MTU must be between 1280 and 9000.", nameof(mtu));
        }

        IReadOnlyList<string> hijackCopy;
        if (dnsHijack is null)
        {
            hijackCopy = GuardRoutePolicy.DefaultDnsHijackEndpoints;
        }
        else
        {
            if (dnsHijack.Count > NetworkLimits.MaxDnsHijack)
            {
                return new CollectionCapExceededError("tunnel.dnsHijack", dnsHijack.Count, NetworkLimits.MaxDnsHijack);
            }

            var copy = new string[dnsHijack.Count];
            for (var i = 0; i < dnsHijack.Count; i++)
            {
                if (!DomainTextRules.IsValidDnsHijackSpec(dnsHijack[i]))
                {
                    return new InvalidValueError(
                        $"DnsHijack entry at index {i} must be a valid host:port or tcp:///udp:// host:port target.",
                        nameof(dnsHijack));
                }

                copy[i] = dnsHijack[i];
            }

            hijackCopy = copy;
        }

        NetworkCidr[] routeCopy;
        if (routeAddresses is null || routeAddresses.Count == 0)
        {
            routeCopy = [];
        }
        else
        {
            routeCopy = new NetworkCidr[routeAddresses.Count];
            for (var i = 0; i < routeAddresses.Count; i++)
            {
                if (routeAddresses[i] is null)
                {
                    return new InvalidValueError($"RouteAddress at index {i} must not be null.", nameof(routeAddresses));
                }

                routeCopy[i] = routeAddresses[i];
            }
        }

        NetworkCidr[] excludeCopy;
        if (routeExcludeAddresses is null || routeExcludeAddresses.Count == 0)
        {
            excludeCopy = [];
        }
        else
        {
            if (routeExcludeAddresses.Count > NetworkLimits.MaxRouteExcludeAddresses)
            {
                return new CollectionCapExceededError(
                    "tunnel.routeExcludeAddresses",
                    routeExcludeAddresses.Count,
                    NetworkLimits.MaxRouteExcludeAddresses);
            }

            excludeCopy = new NetworkCidr[routeExcludeAddresses.Count];
            for (var i = 0; i < routeExcludeAddresses.Count; i++)
            {
                if (routeExcludeAddresses[i] is null)
                {
                    return new InvalidValueError(
                        $"RouteExcludeAddress at index {i} must not be null.",
                        nameof(routeExcludeAddresses));
                }

                excludeCopy[i] = routeExcludeAddresses[i];
            }
        }

        return new TunnelSettings(
            enable,
            stack,
            autoRoute,
            autoRedirect,
            autoDetectInterface,
            strictRoute,
            mtu,
            hijackCopy,
            routeCopy,
            excludeCopy,
            endpointIndependentNat);
    }

    public static TunnelSettings CreateDefault() => new(
        enable: true,
        TunnelStack.Userspace,
        autoRoute: true,
        autoRedirect: false,
        autoDetectInterface: true,
        strictRoute: false,
        mtu: 1500,
        GuardRoutePolicy.DefaultDnsHijackEndpoints,
        routeAddresses: [],
        routeExcludeAddresses: [],
        endpointIndependentNat: false);

    public bool Equals(TunnelSettings? other) =>
        other is not null
        && Enable == other.Enable
        && Stack == other.Stack
        && AutoRoute == other.AutoRoute
        && AutoRedirect == other.AutoRedirect
        && AutoDetectInterface == other.AutoDetectInterface
        && StrictRoute == other.StrictRoute
        && Mtu == other.Mtu
        && DomainTextRules.StringSequenceEquals(DnsHijack, other.DnsHijack)
        && DomainTextRules.SequenceEquals(RouteAddresses, other.RouteAddresses)
        && DomainTextRules.SequenceEquals(RouteExcludeAddresses, other.RouteExcludeAddresses)
        && EndpointIndependentNat == other.EndpointIndependentNat;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enable);
        hash.Add(Stack);
        hash.Add(AutoRoute);
        hash.Add(AutoRedirect);
        hash.Add(AutoDetectInterface);
        hash.Add(StrictRoute);
        hash.Add(Mtu);
        DomainTextRules.AddStringSequenceHash(ref hash, DnsHijack);
        DomainTextRules.AddSequenceHash(ref hash, RouteAddresses);
        DomainTextRules.AddSequenceHash(ref hash, RouteExcludeAddresses);
        hash.Add(EndpointIndependentNat);
        return hash.ToHashCode();
    }
}

public sealed record DnsFallbackFilterSettings
{
    public bool GeoIp { get; }

    public string GeoIpCode { get; }

    public IReadOnlyList<string> GeoSite { get; }

    public IReadOnlyList<NetworkCidr> IpCidr { get; }

    public IReadOnlyList<string> Domain { get; }

    private DnsFallbackFilterSettings(
        bool geoIp,
        string geoIpCode,
        IReadOnlyList<string> geoSite,
        IReadOnlyList<NetworkCidr> ipCidr,
        IReadOnlyList<string> domain)
    {
        GeoIp = geoIp;
        GeoIpCode = geoIpCode;
        GeoSite = geoSite;
        IpCidr = ipCidr;
        Domain = domain;
    }

    public static Result<DnsFallbackFilterSettings> Create(
        bool geoIp = false,
        string? geoIpCode = "CN",
        IReadOnlyList<string>? geoSite = null,
        IReadOnlyList<NetworkCidr>? ipCidr = null,
        IReadOnlyList<string>? domain = null)
    {
        string normalizedCode;
        if (geoIp)
        {
            if (!DomainTextRules.IsBoundedVisibleText(geoIpCode, 16))
            {
                return new InvalidValueError(
                    "GeoIpCode must be 1..16 non-control characters when GeoIp is enabled.",
                    nameof(geoIpCode));
            }

            normalizedCode = geoIpCode;
        }
        else if (string.IsNullOrEmpty(geoIpCode))
        {
            normalizedCode = string.Empty;
        }
        else if (!DomainTextRules.IsBoundedVisibleText(geoIpCode, 16))
        {
            return new InvalidValueError(
                "GeoIpCode must be 1..16 non-control characters when provided.",
                nameof(geoIpCode));
        }
        else
        {
            normalizedCode = geoIpCode;
        }

        string[] geoSiteCopy;
        if (geoSite is null || geoSite.Count == 0)
        {
            geoSiteCopy = [];
        }
        else
        {
            geoSiteCopy = new string[geoSite.Count];
            for (var i = 0; i < geoSite.Count; i++)
            {
                if (!DomainTextRules.IsSafeToken(geoSite[i], NetworkLimits.MaxHostLength))
                {
                    return new InvalidValueError(
                        $"FallbackFilter GeoSite entry at index {i} must be 1..{NetworkLimits.MaxHostLength} safe characters.",
                        nameof(geoSite));
                }

                geoSiteCopy[i] = geoSite[i];
            }
        }

        NetworkCidr[] cidrCopy;
        if (ipCidr is null || ipCidr.Count == 0)
        {
            cidrCopy = [];
        }
        else
        {
            cidrCopy = new NetworkCidr[ipCidr.Count];
            for (var i = 0; i < ipCidr.Count; i++)
            {
                if (ipCidr[i] is null)
                {
                    return new InvalidValueError(
                        $"FallbackFilter IpCidr entry at index {i} must not be null.",
                        nameof(ipCidr));
                }

                cidrCopy[i] = ipCidr[i];
            }
        }

        string[] domainCopy;
        if (domain is null || domain.Count == 0)
        {
            domainCopy = [];
        }
        else
        {
            domainCopy = new string[domain.Count];
            for (var i = 0; i < domain.Count; i++)
            {
                if (!DomainTextRules.IsBoundedVisibleText(domain[i], NetworkLimits.MaxHostLength))
                {
                    return new InvalidValueError(
                        $"FallbackFilter Domain entry at index {i} must be 1..{NetworkLimits.MaxHostLength} non-control characters.",
                        nameof(domain));
                }

                domainCopy[i] = domain[i];
            }
        }

        return new DnsFallbackFilterSettings(geoIp, normalizedCode, geoSiteCopy, cidrCopy, domainCopy);
    }

    public static DnsFallbackFilterSettings CreateDefault() =>
        new(geoIp: false, geoIpCode: "CN", geoSite: [], ipCidr: [], domain: []);

    public bool Equals(DnsFallbackFilterSettings? other) =>
        other is not null
        && GeoIp == other.GeoIp
        && string.Equals(GeoIpCode, other.GeoIpCode, StringComparison.Ordinal)
        && DomainTextRules.StringSequenceEquals(GeoSite, other.GeoSite)
        && DomainTextRules.SequenceEquals(IpCidr, other.IpCidr)
        && DomainTextRules.StringSequenceEquals(Domain, other.Domain);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(GeoIp);
        hash.Add(GeoIpCode, StringComparer.Ordinal);
        DomainTextRules.AddStringSequenceHash(ref hash, GeoSite);
        DomainTextRules.AddSequenceHash(ref hash, IpCidr);
        DomainTextRules.AddStringSequenceHash(ref hash, Domain);
        return hash.ToHashCode();
    }
}

public sealed record DnsSettings
{
    public bool Enable { get; }

    public LoopbackListenEndpoint Listen { get; }

    public bool Ipv6 { get; }

    public DnsResolutionMode ResolutionMode { get; }

    public SyntheticIpPool SyntheticIpPool { get; }

    public IReadOnlyList<string> SyntheticIpBypassPatterns { get; }

    public IReadOnlyList<string> DefaultNameservers { get; }

    public IReadOnlyList<string> ProxyServerNameservers { get; }

    public IReadOnlyList<string> Nameservers { get; }

    public IReadOnlyList<string> Fallback { get; }

    public DnsFallbackFilterSettings FallbackFilter { get; }

    private DnsSettings(
        bool enable,
        LoopbackListenEndpoint listen,
        bool ipv6,
        DnsResolutionMode resolutionMode,
        SyntheticIpPool syntheticIpPool,
        IReadOnlyList<string> syntheticIpBypassPatterns,
        IReadOnlyList<string> defaultNameservers,
        IReadOnlyList<string> proxyServerNameservers,
        IReadOnlyList<string> nameservers,
        IReadOnlyList<string> fallback,
        DnsFallbackFilterSettings fallbackFilter)
    {
        Enable = enable;
        Listen = listen;
        Ipv6 = ipv6;
        ResolutionMode = resolutionMode;
        SyntheticIpPool = syntheticIpPool;
        SyntheticIpBypassPatterns = syntheticIpBypassPatterns;
        DefaultNameservers = defaultNameservers;
        ProxyServerNameservers = proxyServerNameservers;
        Nameservers = nameservers;
        Fallback = fallback;
        FallbackFilter = fallbackFilter;
    }

    public static Result<DnsSettings> Create(
        bool enable,
        LoopbackListenEndpoint listen,
        bool ipv6,
        DnsResolutionMode resolutionMode,
        SyntheticIpPool syntheticIpPool,
        IReadOnlyList<string>? syntheticIpBypassPatterns = null,
        IReadOnlyList<string>? defaultNameservers = null,
        IReadOnlyList<string>? proxyServerNameservers = null,
        IReadOnlyList<string>? nameservers = null,
        IReadOnlyList<string>? fallback = null,
        DnsFallbackFilterSettings? fallbackFilter = null)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(syntheticIpPool);

        if (!Enum.IsDefined(resolutionMode))
        {
            return new InvalidValueError("Unsupported DNS resolution mode.", nameof(resolutionMode));
        }

        var bypassResult = ValidateBypassPatterns(syntheticIpBypassPatterns);
        if (bypassResult.IsFailure)
        {
            return bypassResult.Error;
        }

        var defaultNsResult = ValidateBootstrapNameservers(defaultNameservers);
        if (defaultNsResult.IsFailure)
        {
            return defaultNsResult.Error;
        }

        var proxyNsResult = ValidateResolverList(
            proxyServerNameservers,
            GuardRoutePolicy.DefaultBootstrapNameservers,
            NetworkLimits.MaxProxyServerNameservers,
            "dns.proxyServerNameservers",
            allowEgressTag: false);
        if (proxyNsResult.IsFailure)
        {
            return proxyNsResult.Error;
        }

        var nsResult = ValidateResolverList(
            nameservers,
            GuardRoutePolicy.DefaultNameservers,
            NetworkLimits.MaxNameservers,
            "dns.nameservers",
            allowEgressTag: true);
        if (nsResult.IsFailure)
        {
            return nsResult.Error;
        }

        var fallbackResult = ValidateResolverList(
            fallback,
            [],
            NetworkLimits.MaxFallbackNameservers,
            "dns.fallback",
            allowEgressTag: true);
        if (fallbackResult.IsFailure)
        {
            return fallbackResult.Error;
        }

        return new DnsSettings(
            enable,
            listen,
            ipv6,
            resolutionMode,
            syntheticIpPool,
            bypassResult.Value,
            defaultNsResult.Value,
            proxyNsResult.Value,
            nsResult.Value,
            fallbackResult.Value,
            fallbackFilter ?? DnsFallbackFilterSettings.CreateDefault());
    }

    public static DnsSettings CreateDefault() => new(
        enable: true,
        LoopbackListenEndpoint.Default,
        ipv6: false,
        DnsResolutionMode.SyntheticIp,
        GuardRoutePolicy.DefaultSyntheticIpPool,
        GuardRoutePolicy.DefaultSyntheticIpBypassPatterns,
        GuardRoutePolicy.DefaultBootstrapNameservers,
        GuardRoutePolicy.DefaultBootstrapNameservers,
        GuardRoutePolicy.DefaultNameservers,
        fallback: [],
        DnsFallbackFilterSettings.CreateDefault());

    public bool Equals(DnsSettings? other) =>
        other is not null
        && Enable == other.Enable
        && Equals(Listen, other.Listen)
        && Ipv6 == other.Ipv6
        && ResolutionMode == other.ResolutionMode
        && Equals(SyntheticIpPool, other.SyntheticIpPool)
        && DomainTextRules.StringSequenceEquals(SyntheticIpBypassPatterns, other.SyntheticIpBypassPatterns)
        && DomainTextRules.StringSequenceEquals(DefaultNameservers, other.DefaultNameservers)
        && DomainTextRules.StringSequenceEquals(ProxyServerNameservers, other.ProxyServerNameservers)
        && DomainTextRules.StringSequenceEquals(Nameservers, other.Nameservers)
        && DomainTextRules.StringSequenceEquals(Fallback, other.Fallback)
        && Equals(FallbackFilter, other.FallbackFilter);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enable);
        hash.Add(Listen);
        hash.Add(Ipv6);
        hash.Add(ResolutionMode);
        hash.Add(SyntheticIpPool);
        DomainTextRules.AddStringSequenceHash(ref hash, SyntheticIpBypassPatterns);
        DomainTextRules.AddStringSequenceHash(ref hash, DefaultNameservers);
        DomainTextRules.AddStringSequenceHash(ref hash, ProxyServerNameservers);
        DomainTextRules.AddStringSequenceHash(ref hash, Nameservers);
        DomainTextRules.AddStringSequenceHash(ref hash, Fallback);
        hash.Add(FallbackFilter);
        return hash.ToHashCode();
    }

    private static Result<IReadOnlyList<string>> ValidateBypassPatterns(IReadOnlyList<string>? patterns)
    {
        if (patterns is null)
        {
            return Result.Success<IReadOnlyList<string>>(GuardRoutePolicy.DefaultSyntheticIpBypassPatterns);
        }

        return LoopbackBypass.ValidateAndMerge(
            patterns,
            GuardRoutePolicy.MandatorySyntheticIpBypassPatterns,
            NetworkLimits.MaxSyntheticIpBypassPatterns,
            "dns.syntheticIpBypassPatterns",
            "SyntheticIpBypassPattern",
            nameof(patterns));
    }

    private static Result<IReadOnlyList<string>> ValidateBootstrapNameservers(IReadOnlyList<string>? servers)
    {
        if (servers is null)
        {
            return Result.Success<IReadOnlyList<string>>(GuardRoutePolicy.DefaultBootstrapNameservers);
        }

        if (servers.Count > NetworkLimits.MaxDefaultNameservers)
        {
            return new CollectionCapExceededError(
                "dns.defaultNameservers",
                servers.Count,
                NetworkLimits.MaxDefaultNameservers);
        }

        var copy = new string[servers.Count];
        for (var i = 0; i < servers.Count; i++)
        {
            if (!DomainTextRules.TryExtractResolverHost(servers[i], out var host, out var egressTag)
                || egressTag is not null
                || !DomainTextRules.TryParseStrictIpAddress(host, out _, out _))
            {
                return new InvalidValueError(
                    $"DefaultNameserver at index {i} must use an IPv4 or IPv6 literal without an egress tag.",
                    nameof(servers));
            }

            copy[i] = servers[i].Trim();
        }

        return Result.Success<IReadOnlyList<string>>(copy);
    }

    private static Result<IReadOnlyList<string>> ValidateResolverList(
        IReadOnlyList<string>? servers,
        IReadOnlyList<string> defaultServers,
        int maxCount,
        string fieldName,
        bool allowEgressTag)
    {
        if (servers is null)
        {
            return Result.Success<IReadOnlyList<string>>(defaultServers);
        }

        if (servers.Count > maxCount)
        {
            return new CollectionCapExceededError(fieldName, servers.Count, maxCount);
        }

        var copy = new string[servers.Count];
        for (var i = 0; i < servers.Count; i++)
        {
            if (!DomainTextRules.TryExtractResolverHost(servers[i], out _, out var egressTag))
            {
                return new InvalidValueError(
                    $"Resolver entry at index {i} in '{fieldName}' must be a valid IP, host:port, or DNS URI.",
                    fieldName);
            }

            if (egressTag is not null && !allowEgressTag)
            {
                return new InvalidValueError(
                    $"Egress '#Group' suffix is not allowed in '{fieldName}'.",
                    fieldName);
            }

            copy[i] = servers[i].Trim();
        }

        return Result.Success<IReadOnlyList<string>>(copy);
    }
}

public sealed record ProtocolSniffRule
{
    private const int MaxPortSpecsPerProtocol = 64;

    public IReadOnlyList<string> Ports { get; }

    public bool? OverrideDestination { get; }

    private ProtocolSniffRule(IReadOnlyList<string> ports, bool? overrideDestination)
    {
        Ports = ports;
        OverrideDestination = overrideDestination;
    }

    public static Result<ProtocolSniffRule> Create(
        IReadOnlyList<string>? ports,
        bool? overrideDestination = null)
    {
        if (ports is null)
        {
            return new InvalidValueError("Sniffer protocol Ports list must not be null.", nameof(ports));
        }

        if (ports.Count > MaxPortSpecsPerProtocol)
        {
            return new CollectionCapExceededError("sniffer.ports", ports.Count, MaxPortSpecsPerProtocol);
        }

        var copy = new string[ports.Count];
        for (var i = 0; i < ports.Count; i++)
        {
            if (!DomainTextRules.IsValidPortOrRange(ports[i]))
            {
                return new InvalidValueError(
                    $"Sniffer port at index {i} must be N (1..65535) or A-B (1 <= A < B <= 65535).",
                    nameof(ports));
            }

            copy[i] = ports[i];
        }

        return new ProtocolSniffRule(copy, overrideDestination);
    }

    public bool Equals(ProtocolSniffRule? other) =>
        other is not null
        && OverrideDestination == other.OverrideDestination
        && DomainTextRules.StringSequenceEquals(Ports, other.Ports);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(OverrideDestination);
        DomainTextRules.AddStringSequenceHash(ref hash, Ports);
        return hash.ToHashCode();
    }
}

public sealed record SnifferSettings
{
    private static readonly FrozenDictionary<SniffProtocol, ProtocolSniffRule> DefaultProtocols =
        new Dictionary<SniffProtocol, ProtocolSniffRule>
        {
            [SniffProtocol.Http] = ProtocolSniffRule.Create(["80", "8080-8880"], overrideDestination: true).Value,
            [SniffProtocol.Tls] = ProtocolSniffRule.Create(["443", "8443"], overrideDestination: false).Value,
            [SniffProtocol.Quic] = ProtocolSniffRule.Create(["443", "8443"], overrideDestination: false).Value,
        }.ToFrozenDictionary();

    public bool Enable { get; }

    public bool ForceDnsMapping { get; }

    public bool ParsePureIp { get; }

    public bool OverrideDestination { get; }

    public IReadOnlyDictionary<SniffProtocol, ProtocolSniffRule> Protocols { get; }

    public IReadOnlyList<string> SkipDomains { get; }

    public IReadOnlyList<string> ForceDomains { get; }

    private SnifferSettings(
        bool enable,
        bool forceDnsMapping,
        bool parsePureIp,
        bool overrideDestination,
        IReadOnlyDictionary<SniffProtocol, ProtocolSniffRule> protocols,
        IReadOnlyList<string> skipDomains,
        IReadOnlyList<string> forceDomains)
    {
        Enable = enable;
        ForceDnsMapping = forceDnsMapping;
        ParsePureIp = parsePureIp;
        OverrideDestination = overrideDestination;
        Protocols = protocols;
        SkipDomains = skipDomains;
        ForceDomains = forceDomains;
    }

    public static Result<SnifferSettings> Create(
        bool enable,
        bool forceDnsMapping,
        bool parsePureIp,
        bool overrideDestination,
        IReadOnlyDictionary<SniffProtocol, ProtocolSniffRule>? protocols = null,
        IReadOnlyList<string>? skipDomains = null,
        IReadOnlyList<string>? forceDomains = null)
    {
        IReadOnlyDictionary<SniffProtocol, ProtocolSniffRule> protocolCopy;
        if (protocols is null)
        {
            protocolCopy = DefaultProtocols;
        }
        else if (protocols.Count == 0)
        {
            protocolCopy = FrozenDictionary<SniffProtocol, ProtocolSniffRule>.Empty;
        }
        else
        {
            var dict = new Dictionary<SniffProtocol, ProtocolSniffRule>(protocols.Count);
            foreach (var kv in protocols)
            {
                if (!Enum.IsDefined(kv.Key))
                {
                    return new InvalidValueError("Unsupported sniffer protocol.", nameof(protocols));
                }

                if (kv.Value is null)
                {
                    return new InvalidValueError(
                        $"Sniffer rule for protocol '{kv.Key}' must not be null.",
                        nameof(protocols));
                }

                dict[kv.Key] = kv.Value;
            }

            protocolCopy = dict.ToFrozenDictionary();
        }

        var skipResult = ValidateDomainList(skipDomains, "sniffer.skipDomains");
        if (skipResult.IsFailure)
        {
            return skipResult.Error;
        }

        var forceResult = ValidateDomainList(forceDomains, "sniffer.forceDomains");
        if (forceResult.IsFailure)
        {
            return forceResult.Error;
        }

        return new SnifferSettings(
            enable,
            forceDnsMapping,
            parsePureIp,
            overrideDestination,
            protocolCopy,
            skipResult.Value,
            forceResult.Value);
    }

    public static SnifferSettings CreateDefault() => new(
        enable: true,
        forceDnsMapping: true,
        parsePureIp: true,
        overrideDestination: false,
        DefaultProtocols,
        skipDomains: [],
        forceDomains: []);

    public bool Equals(SnifferSettings? other) =>
        other is not null
        && Enable == other.Enable
        && ForceDnsMapping == other.ForceDnsMapping
        && ParsePureIp == other.ParsePureIp
        && OverrideDestination == other.OverrideDestination
        && DomainTextRules.DictionaryEquals(Protocols, other.Protocols)
        && DomainTextRules.StringSequenceEquals(SkipDomains, other.SkipDomains)
        && DomainTextRules.StringSequenceEquals(ForceDomains, other.ForceDomains);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enable);
        hash.Add(ForceDnsMapping);
        hash.Add(ParsePureIp);
        hash.Add(OverrideDestination);
        hash.Add(Protocols.Count);
        foreach (var protocol in Enum.GetValues<SniffProtocol>())
        {
            if (Protocols.TryGetValue(protocol, out var rule))
            {
                hash.Add(protocol);
                hash.Add(rule);
            }
        }

        DomainTextRules.AddStringSequenceHash(ref hash, SkipDomains);
        DomainTextRules.AddStringSequenceHash(ref hash, ForceDomains);
        return hash.ToHashCode();
    }

    private static Result<IReadOnlyList<string>> ValidateDomainList(IReadOnlyList<string>? domains, string field)
    {
        if (domains is null || domains.Count == 0)
        {
            return Result.Success<IReadOnlyList<string>>([]);
        }

        if (domains.Count > NetworkLimits.MaxSyntheticIpBypassPatterns)
        {
            return new CollectionCapExceededError(field, domains.Count, NetworkLimits.MaxSyntheticIpBypassPatterns);
        }

        var copy = new string[domains.Count];
        for (var i = 0; i < domains.Count; i++)
        {
            if (!DomainTextRules.IsBoundedVisibleText(domains[i], NetworkLimits.MaxHostLength))
            {
                return new InvalidValueError(
                    $"Domain pattern at index {i} in '{field}' must be 1..{NetworkLimits.MaxHostLength} non-control characters.",
                    field);
            }

            copy[i] = domains[i];
        }

        return Result.Success<IReadOnlyList<string>>(copy);
    }
}

public sealed record ExitSpec
{
    public Guid Id { get; }

    public ProxyName Name { get; }

    public ExitProtocol Protocol { get; }

    public HostEndpoint Server { get; }

    public ListenPort Port { get; }

    public bool Udp { get; }

    public bool ExcludeFromAutoProbe { get; }

    public ExitProtocolOptions Options { get; }

    public SecretReference? SecretRef { get; }

    private ExitSpec(
        Guid id,
        ProxyName name,
        ExitProtocol protocol,
        HostEndpoint server,
        ListenPort port,
        bool udp,
        bool excludeFromAutoProbe,
        ExitProtocolOptions options,
        SecretReference? secretRef)
    {
        Id = id;
        Name = name;
        Protocol = protocol;
        Server = server;
        Port = port;
        Udp = udp;
        ExcludeFromAutoProbe = excludeFromAutoProbe;
        Options = options;
        SecretRef = secretRef;
    }

    public static Result<ExitSpec> Create(
        Guid id,
        ProxyName name,
        ExitProtocol protocol,
        HostEndpoint server,
        ListenPort port,
        bool udp,
        bool excludeFromAutoProbe,
        ExitProtocolOptions options,
        SecretReference? secretRef = null) =>
        ValidateAndBuild(id, name, protocol, server, port, udp, excludeFromAutoProbe, options, secretRef,
            allowLegacyGlobalName: false);

    public static Result<ExitSpec> Rehydrate(
        Guid id,
        ProxyName name,
        ExitProtocol protocol,
        HostEndpoint server,
        ListenPort port,
        bool udp,
        bool excludeFromAutoProbe,
        ExitProtocolOptions options,
        SecretReference? secretRef = null) =>
        ValidateAndBuild(id, name, protocol, server, port, udp, excludeFromAutoProbe, options, secretRef,
            allowLegacyGlobalName: true);

    private static Result<ExitSpec> ValidateAndBuild(
        Guid id,
        ProxyName name,
        ExitProtocol protocol,
        HostEndpoint server,
        ListenPort port,
        bool udp,
        bool excludeFromAutoProbe,
        ExitProtocolOptions options,
        SecretReference? secretRef,
        bool allowLegacyGlobalName)
    {
        if (id == Guid.Empty)
        {
            return new InvalidValueError("Exit Id must not be empty.", nameof(id));
        }

        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(port);
        ArgumentNullException.ThrowIfNull(options);

        var isReserved = allowLegacyGlobalName
            ? name.IsBuiltIn || string.Equals(name.Value, "PASS", StringComparison.OrdinalIgnoreCase)
            : name.IsReservedBuiltInName;
        if (isReserved)
        {
            return new ReservedNameError("Exit", name.Value);
        }

        if (!Enum.IsDefined(protocol))
        {
            return new InvalidValueError("Unsupported exit protocol.", nameof(protocol));
        }

        if (options.Protocol != protocol)
        {
            return new ExitOptionsProtocolMismatchError(name, protocol, options.Protocol);
        }

        if (secretRef is { Value: var secretGuid } && secretGuid == Guid.Empty)
        {
            return new InvalidValueError("Exit SecretRef must not be empty when provided.", nameof(secretRef));
        }

        return new ExitSpec(id, name, protocol, server, port, udp, excludeFromAutoProbe, options, secretRef);
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Retaining a write-only exit secret is permitted only when the authentication destination, protocol,
    // and transport/TLS security options are unchanged.
    public bool HasSameCredentialBinding(ExitSpec other) =>
        other is not null
        && Protocol == other.Protocol
        && Server == other.Server
        && Port == other.Port
        && Options.HasSameCredentialBinding(other.Options);
}

public sealed record ProxyProviderSpec
{
    public Guid Id { get; }

    public ProviderName Name { get; }

    public ProviderSourceKind SourceKind { get; }

    public SafeHttpUrl? RemoteUrl { get; }

    public SecretReference? RemoteUrlSecretRef { get; }

    public SafeRelativeFilePath? LocalFilePath { get; }

    public int? RefreshIntervalSeconds { get; }

    public SafeHttpUrl? HealthCheckUrl { get; }

    public int? HealthCheckIntervalSeconds { get; }

    public bool HealthCheckLazy { get; }

    private ProxyProviderSpec(
        Guid id,
        ProviderName name,
        ProviderSourceKind sourceKind,
        SafeHttpUrl? remoteUrl,
        SecretReference? remoteUrlSecretRef,
        SafeRelativeFilePath? localFilePath,
        int? refreshIntervalSeconds,
        SafeHttpUrl? healthCheckUrl,
        int? healthCheckIntervalSeconds,
        bool healthCheckLazy)
    {
        Id = id;
        Name = name;
        SourceKind = sourceKind;
        RemoteUrl = remoteUrl;
        RemoteUrlSecretRef = remoteUrlSecretRef;
        LocalFilePath = localFilePath;
        RefreshIntervalSeconds = refreshIntervalSeconds;
        HealthCheckUrl = healthCheckUrl;
        HealthCheckIntervalSeconds = healthCheckIntervalSeconds;
        HealthCheckLazy = healthCheckLazy;
    }

    public static Result<ProxyProviderSpec> Create(
        Guid id,
        ProviderName name,
        ProviderSourceKind sourceKind,
        SafeHttpUrl? remoteUrl = null,
        SecretReference? remoteUrlSecretRef = null,
        SafeRelativeFilePath? localFilePath = null,
        int? refreshIntervalSeconds = null,
        SafeHttpUrl? healthCheckUrl = null,
        int? healthCheckIntervalSeconds = null,
        bool healthCheckLazy = true)
    {
        if (id == Guid.Empty)
        {
            return new InvalidValueError("ProxyProvider Id must not be empty.", nameof(id));
        }

        ArgumentNullException.ThrowIfNull(name);

        if (!Enum.IsDefined(sourceKind))
        {
            return new InvalidValueError("Unsupported proxy provider source kind.", nameof(sourceKind));
        }

        if (remoteUrlSecretRef is { Value: var secretGuid } && secretGuid == Guid.Empty)
        {
            return new InvalidValueError(
                "ProxyProvider RemoteUrlSecretRef must not be empty when provided.",
                nameof(remoteUrlSecretRef));
        }

        if (sourceKind == ProviderSourceKind.Remote && remoteUrl is null && remoteUrlSecretRef is null)
        {
            return new InvalidValueError(
                "Remote proxy provider requires either RemoteUrl or RemoteUrlSecretRef.",
                nameof(remoteUrl));
        }

        if (sourceKind == ProviderSourceKind.LocalFile && localFilePath is null)
        {
            return new InvalidValueError(
                "LocalFile proxy provider requires a valid LocalFilePath.",
                nameof(localFilePath));
        }

        if (refreshIntervalSeconds is < 60 or > 604800)
        {
            return new InvalidValueError(
                "ProxyProvider RefreshIntervalSeconds must be between 60 and 604800 when set.",
                nameof(refreshIntervalSeconds));
        }

        if (healthCheckUrl is not null && !healthCheckUrl.IsAllowedHealthCheckUrl)
        {
            return new InvalidValueError(
                "HealthCheckUrl must be an https:// URL or a loopback http:// URL.",
                nameof(healthCheckUrl));
        }

        if (healthCheckIntervalSeconds is < 30 or > 86400)
        {
            return new InvalidValueError(
                "ProxyProvider HealthCheckIntervalSeconds must be between 30 and 86400 when set.",
                nameof(healthCheckIntervalSeconds));
        }

        return new ProxyProviderSpec(
            id,
            name,
            sourceKind,
            remoteUrl,
            remoteUrlSecretRef,
            localFilePath,
            refreshIntervalSeconds,
            healthCheckUrl,
            healthCheckIntervalSeconds,
            healthCheckLazy);
    }
}

public sealed record RuleProviderSpec
{
    public Guid Id { get; }

    public ProviderName Name { get; }

    public ProviderSourceKind SourceKind { get; }

    public RuleSetBehavior Behavior { get; }

    public RuleSetFormat Format { get; }

    public SafeHttpUrl? RemoteUrl { get; }

    public SecretReference? RemoteUrlSecretRef { get; }

    public SafeRelativeFilePath? LocalFilePath { get; }

    public int? RefreshIntervalSeconds { get; }

    private RuleProviderSpec(
        Guid id,
        ProviderName name,
        ProviderSourceKind sourceKind,
        RuleSetBehavior behavior,
        RuleSetFormat format,
        SafeHttpUrl? remoteUrl,
        SecretReference? remoteUrlSecretRef,
        SafeRelativeFilePath? localFilePath,
        int? refreshIntervalSeconds)
    {
        Id = id;
        Name = name;
        SourceKind = sourceKind;
        Behavior = behavior;
        Format = format;
        RemoteUrl = remoteUrl;
        RemoteUrlSecretRef = remoteUrlSecretRef;
        LocalFilePath = localFilePath;
        RefreshIntervalSeconds = refreshIntervalSeconds;
    }

    public static Result<RuleProviderSpec> Create(
        Guid id,
        ProviderName name,
        ProviderSourceKind sourceKind,
        RuleSetBehavior behavior,
        RuleSetFormat format,
        SafeHttpUrl? remoteUrl = null,
        SecretReference? remoteUrlSecretRef = null,
        SafeRelativeFilePath? localFilePath = null,
        int? refreshIntervalSeconds = null)
    {
        if (id == Guid.Empty)
        {
            return new InvalidValueError("RuleProvider Id must not be empty.", nameof(id));
        }

        ArgumentNullException.ThrowIfNull(name);

        if (!Enum.IsDefined(sourceKind))
        {
            return new InvalidValueError("Unsupported rule provider source kind.", nameof(sourceKind));
        }

        if (!Enum.IsDefined(behavior))
        {
            return new InvalidValueError("Unsupported rule set behavior.", nameof(behavior));
        }

        if (!Enum.IsDefined(format))
        {
            return new InvalidValueError("Unsupported rule set format.", nameof(format));
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Binary .mrs rule providers are suspended until a bounded Zstd + MRS structural verifier exists (ADR-017).
        if (format == RuleSetFormat.Binary)
        {
            return new InvalidValueError(
                "Binary '.mrs' rule providers are suspended until bounded format verification is implemented.",
                nameof(format));
        }

        if (remoteUrlSecretRef is { Value: var secretGuid } && secretGuid == Guid.Empty)
        {
            return new InvalidValueError(
                "RuleProvider RemoteUrlSecretRef must not be empty when provided.",
                nameof(remoteUrlSecretRef));
        }

        if (sourceKind == ProviderSourceKind.Remote && remoteUrl is null && remoteUrlSecretRef is null)
        {
            return new InvalidValueError(
                "Remote rule provider requires either RemoteUrl or RemoteUrlSecretRef.",
                nameof(remoteUrl));
        }

        if (sourceKind == ProviderSourceKind.LocalFile && localFilePath is null)
        {
            return new InvalidValueError(
                "LocalFile rule provider requires a valid LocalFilePath.",
                nameof(localFilePath));
        }

        if (refreshIntervalSeconds is < 60 or > 604800)
        {
            return new InvalidValueError(
                "RuleProvider RefreshIntervalSeconds must be between 60 and 604800 when set.",
                nameof(refreshIntervalSeconds));
        }

        return new RuleProviderSpec(
            id,
            name,
            sourceKind,
            behavior,
            format,
            remoteUrl,
            remoteUrlSecretRef,
            localFilePath,
            refreshIntervalSeconds);
    }
}

public sealed record ProxyGroupSpec
{
    public Guid Id { get; }

    public GroupName Name { get; }

    public ProxyGroupKind Kind { get; }

    public IReadOnlyList<ProxyName> Proxies { get; }

    public IReadOnlyList<ProviderName> UseProviders { get; }

    public SafeHttpUrl? HealthCheckUrl { get; }

    public int? HealthCheckIntervalSeconds { get; }

    public int? HealthCheckTimeoutMs { get; }

    public bool Lazy { get; }

    public string? LoadBalanceStrategy { get; }

    private ProxyGroupSpec(
        Guid id,
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName> proxies,
        IReadOnlyList<ProviderName> useProviders,
        SafeHttpUrl? healthCheckUrl,
        int? healthCheckIntervalSeconds,
        int? healthCheckTimeoutMs,
        bool lazy,
        string? loadBalanceStrategy)
    {
        Id = id;
        Name = name;
        Kind = kind;
        Proxies = proxies;
        UseProviders = useProviders;
        HealthCheckUrl = healthCheckUrl;
        HealthCheckIntervalSeconds = healthCheckIntervalSeconds;
        HealthCheckTimeoutMs = healthCheckTimeoutMs;
        Lazy = lazy;
        LoadBalanceStrategy = loadBalanceStrategy;
    }

    public static Result<ProxyGroupSpec> Create(
        Guid id,
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName>? proxies = null,
        IReadOnlyList<ProviderName>? useProviders = null,
        SafeHttpUrl? healthCheckUrl = null,
        int? healthCheckIntervalSeconds = null,
        int? healthCheckTimeoutMs = null,
        bool lazy = true,
        string? loadBalanceStrategy = null)
    {
        if (id == Guid.Empty)
        {
            return new InvalidValueError("ProxyGroup Id must not be empty.", nameof(id));
        }

        ArgumentNullException.ThrowIfNull(name);

        if (!Enum.IsDefined(kind))
        {
            return new InvalidValueError("Unsupported proxy group kind.", nameof(kind));
        }

        ProxyName[] proxyCopy;
        if (proxies is null || proxies.Count == 0)
        {
            proxyCopy = [];
        }
        else
        {
            proxyCopy = new ProxyName[proxies.Count];
            for (var i = 0; i < proxies.Count; i++)
            {
                var member = proxies[i];
                if (member is null)
                {
                    return new InvalidValueError($"ProxyGroup member at index {i} must not be null.", nameof(proxies));
                }

                if (string.Equals(member.Value, name.Value, StringComparison.Ordinal))
                {
                    return new ProxyGroupSelfReferenceError(name);
                }

                proxyCopy[i] = member;
            }
        }

        ProviderName[] providerCopy;
        if (useProviders is null || useProviders.Count == 0)
        {
            providerCopy = [];
        }
        else
        {
            providerCopy = new ProviderName[useProviders.Count];
            for (var i = 0; i < useProviders.Count; i++)
            {
                if (useProviders[i] is null)
                {
                    return new InvalidValueError(
                        $"ProxyGroup UseProviders entry at index {i} must not be null.",
                        nameof(useProviders));
                }

                providerCopy[i] = useProviders[i];
            }
        }

        if (proxyCopy.Length == 0 && providerCopy.Length == 0)
        {
            return new EmptyProxyGroupError(name);
        }

        if (healthCheckUrl is not null && !healthCheckUrl.IsAllowedHealthCheckUrl)
        {
            return new InvalidValueError(
                "HealthCheckUrl must be an https:// URL or a loopback http:// URL.",
                nameof(healthCheckUrl));
        }

        if (healthCheckIntervalSeconds is < 10 or > 86400)
        {
            return new InvalidValueError(
                "HealthCheckIntervalSeconds must be between 10 and 86400 when set.",
                nameof(healthCheckIntervalSeconds));
        }

        if (healthCheckTimeoutMs is < 500 or > 30000)
        {
            return new InvalidValueError(
                "HealthCheckTimeoutMs must be between 500 and 30000 when set.",
                nameof(healthCheckTimeoutMs));
        }

        if (loadBalanceStrategy is not null && !DomainTextRules.IsSafeToken(loadBalanceStrategy, 64))
        {
            return new InvalidValueError(
                "LoadBalanceStrategy must be 1..64 safe non-whitespace characters when set.",
                nameof(loadBalanceStrategy));
        }

        return new ProxyGroupSpec(
            id,
            name,
            kind,
            proxyCopy,
            providerCopy,
            healthCheckUrl,
            healthCheckIntervalSeconds,
            healthCheckTimeoutMs,
            lazy,
            loadBalanceStrategy);
    }

    public bool Equals(ProxyGroupSpec? other) =>
        other is not null
        && Id == other.Id
        && Equals(Name, other.Name)
        && Kind == other.Kind
        && DomainTextRules.SequenceEquals(Proxies, other.Proxies)
        && DomainTextRules.SequenceEquals(UseProviders, other.UseProviders)
        && Equals(HealthCheckUrl, other.HealthCheckUrl)
        && HealthCheckIntervalSeconds == other.HealthCheckIntervalSeconds
        && HealthCheckTimeoutMs == other.HealthCheckTimeoutMs
        && Lazy == other.Lazy
        && string.Equals(LoadBalanceStrategy, other.LoadBalanceStrategy, StringComparison.Ordinal);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Id);
        hash.Add(Name);
        hash.Add(Kind);
        DomainTextRules.AddSequenceHash(ref hash, Proxies);
        DomainTextRules.AddSequenceHash(ref hash, UseProviders);
        hash.Add(HealthCheckUrl);
        hash.Add(HealthCheckIntervalSeconds);
        hash.Add(HealthCheckTimeoutMs);
        hash.Add(Lazy);
        hash.Add(LoadBalanceStrategy, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}
