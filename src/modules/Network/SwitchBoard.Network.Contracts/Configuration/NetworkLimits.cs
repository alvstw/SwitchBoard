namespace SwitchBoard.Network.Contracts.Configuration;

/// <summary>
/// Structural bounds and safety caps for canonical network configuration.
/// </summary>
public static class NetworkLimits
{
    public const int CurrentSchemaVersion = 1;
    public const int MaxExits = 512;
    public const int MaxProxyProviders = 64;
    public const int MaxProxyGroups = 128;
    public const int MaxRuleProviders = 128;
    public const int MaxRules = 10_000;
    public const int MaxRuleDepth = 8;
    public const int MaxBypassHosts = 128;
    public const int MaxDnsHijack = 32;
    public const int MaxRouteExcludeAddresses = 128;
    public const int MaxSyntheticIpBypassPatterns = 256;
    public const int MaxDefaultNameservers = 16;
    public const int MaxProxyServerNameservers = 16;
    public const int MaxNameservers = 32;
    public const int MaxFallbackNameservers = 32;
    public const int MaxNameLength = 128;
    public const int MaxHostLength = 253;
    public const int MaxCompiledConfigBytes = 4 * 1024 * 1024;
    public const int DigestHexLength = 64;
}
