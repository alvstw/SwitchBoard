namespace SwitchBoard.Network.Contracts.Configuration;

public enum TrafficMode
{
    SystemProxy = 1,
    Tun = 2,
}

public enum GuardMode
{
    Off = 1,
    GuardTunnel = 2,
}

public enum GuardFaultPolicy
{
    HoldUntilUnseal = 1,
    ReleaseAfterTimeout = 2,
}

public enum RoutingMode
{
    Rule = 1,
    Global = 2,
    Direct = 3,
}

public enum EngineLogLevel
{
    Silent = 1,
    Error = 2,
    Warning = 3,
    Info = 4,
    Debug = 5,
}

public enum TunnelStack
{
    System = 1,
    Userspace = 2,
    Hybrid = 3,
}

public enum DnsResolutionMode
{
    SyntheticIp = 1,
    MappedHost = 2,
}

public enum SniffProtocol
{
    Http = 1,
    Tls = 2,
    Quic = 3,
}

public enum ExitProtocol
{
    Shadowsocks = 1,
    Trojan = 2,
    VMess = 3,
    VLess = 4,
    Hysteria2 = 5,
    WireGuard = 6,
    Socks5 = 7,
    Http = 8,
    Tuic = 9,
}

public enum ProxyGroupKind
{
    Select = 1,
    UrlTest = 2,
    Fallback = 3,
    LoadBalance = 4,
}

public enum RuleKind
{
    Domain = 1,
    DomainSuffix = 2,
    DomainKeyword = 3,
    IpCidr = 4,
    IpCidr6 = 5,
    GeoIp = 6,
    GeoSite = 7,
    RuleSet = 8,
    ProcessName = 9,
    Network = 10,
    DstPort = 11,
    Match = 12,
    And = 13,
    Or = 14,
    Not = 15,
}

public enum ProviderSourceKind
{
    Remote = 1,
    LocalFile = 2,
}

public enum RuleSetBehavior
{
    Domain = 1,
    IpCidr = 2,
    Classical = 3,
}

public enum RuleSetFormat
{
    Structured = 1,
    PlainText = 2,
    Binary = 3,
}

public enum GeodataKind
{
    GeoIp = 1,
    GeoSite = 2,
    CountryMmdb = 3,
    AsnMmdb = 4,
}
