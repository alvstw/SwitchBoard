using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

public sealed record UnsupportedSchemaVersionError(int ActualVersion, int ExpectedVersion)
    : Error(
        ErrorCode.ValidationFailed,
        $"Unsupported network configuration schema version {ActualVersion}; expected {ExpectedVersion}.");

public sealed record SystemProxyListenerRequiredError()
    : Error(
        ErrorCode.ValidationFailed,
        "SystemProxy mode requires at least one enabled proxy listener (ProxyPort, HttpPort, or SocksPort).");

public sealed record TunnelRequiredError()
    : Error(
        ErrorCode.ValidationFailed,
        "Tunnel.Enable must be true when Traffic.Mode is Tun.");

public sealed record PortCollisionError(string PortName, int PortValue)
    : Error(
        ErrorCode.Conflict,
        $"Port {PortValue} for {PortName} collides with another enabled listener port.");

public sealed record GuardLinkOverlapError(string PoolCidr, string GuardLinkCidr)
    : Error(
        ErrorCode.ValidationFailed,
        $"Synthetic IP pool '{PoolCidr}' overlaps GuardTunnel link CIDR '{GuardLinkCidr}'.");

public sealed record GuardRequiresDnsError()
    : Error(
        ErrorCode.ValidationFailed,
        "Dns.Enable must be true when Traffic.Mode is Tun and GuardMode is GuardTunnel.");

public sealed record GuardUnusableDnsTargetError(DnsResolutionMode ResolutionMode, string ListenEndpoint)
    : Error(
        ErrorCode.ValidationFailed,
        ResolutionMode == DnsResolutionMode.MappedHost
            ? $"MappedHost DNS mode under GuardTunnel requires Dns.Listen to be 127.0.0.1:53 (got '{ListenEndpoint}')."
            : "GuardTunnel requires a usable session DNS target derived from Dns settings.");

public sealed record GuardRouteCollisionError(string RouteCidr, string ConflictingGuardRoute)
    : Error(
        ErrorCode.ValidationFailed,
        $"Route '{RouteCidr}' collides with or contains active guard route '{ConflictingGuardRoute}'; overlapping routes must have a strictly longer prefix length.");

public sealed record SyntheticIpPoolExcludedError(string PoolCidr)
    : Error(
        ErrorCode.ValidationFailed,
        $"Effective IPv4 tunnel routes do not cover Dns.SyntheticIpPool '{PoolCidr}' after exclusions.");

public sealed record ZeroNetworkRouteError(string RouteCidr)
    : Error(
        ErrorCode.ValidationFailed,
        $"Effective tunnel route '{RouteCidr}' is a zero-network prefix (0.0.0.0/* or ::/*), which is forbidden.");

public sealed record CollectionCapExceededError(string CollectionName, int ActualCount, int MaxCount)
    : Error(
        ErrorCode.ValidationFailed,
        $"Collection '{CollectionName}' has {ActualCount} entries, exceeding the maximum of {MaxCount}.");

public sealed record ReservedNameError(string EntityKind, string Name)
    : Error(
        ErrorCode.ValidationFailed,
        $"{EntityKind} name '{Name}' conflicts with a reserved built-in target name.");

public sealed record DuplicateConfigurationNameError(string EntityKind, string Name)
    : Error(
        ErrorCode.Conflict,
        $"Duplicate {EntityKind} name '{Name}'.");

public sealed record ProxyNameCollisionError(string Name)
    : Error(
        ErrorCode.Conflict,
        $"Proxy group name '{Name}' collides with an exit of the same name.");

public sealed record EmptyProxyGroupError(GroupName GroupName)
    : Error(
        ErrorCode.ValidationFailed,
        $"Proxy group '{GroupName}' must declare at least one proxy member or provider.");

public sealed record ProxyGroupSelfReferenceError(GroupName GroupName)
    : Error(
        ErrorCode.ValidationFailed,
        $"Proxy group '{GroupName}' cannot reference itself.");

public sealed record ProxyGroupCycleError(string GroupName)
    : Error(
        ErrorCode.ValidationFailed,
        $"Cycle detected in proxy group references involving '{GroupName}'.");

public sealed record DanglingProxyTargetError(string Source, string Target)
    : Error(
        ErrorCode.ValidationFailed,
        $"Target '{Target}' referenced by {Source} does not match any exit, proxy group, DIRECT, or REJECT.");

public sealed record GlobalTargetRequiredError()
    : Error(
        ErrorCode.ValidationFailed,
        "Global routing mode requires a configured proxy group or proxy as basic.globalTarget.");

public sealed record GlobalTargetNotAllowedError(string Target)
    : Error(
        ErrorCode.ValidationFailed,
        $"Global routing target '{Target}' must be a configured proxy group or proxy (use Direct routing mode for direct traffic).");

public sealed record DanglingProviderReferenceError(string Source, string ProviderName)
    : Error(
        ErrorCode.ValidationFailed,
        $"Provider '{ProviderName}' referenced by {Source} does not exist.");

public sealed record DanglingDnsEgressTagError(string EgressTag)
    : Error(
        ErrorCode.ValidationFailed,
        $"DNS egress tag '#{EgressTag}' does not match any proxy group, exit, DIRECT, or REJECT.");

public sealed record ExitOptionsProtocolMismatchError(
    ProxyName ExitName,
    ExitProtocol ExpectedProtocol,
    ExitProtocol ActualProtocol)
    : Error(
        ErrorCode.ValidationFailed,
        $"Exit '{ExitName}' options protocol '{ActualProtocol}' does not match exit protocol '{ExpectedProtocol}'.");

public sealed record RuleDepthExceededError(int MaxDepth)
    : Error(
        ErrorCode.ValidationFailed,
        $"Compound routing rule nesting exceeds maximum depth {MaxDepth}.");

public sealed record InvalidCompoundRuleArityError(RuleKind Operator, int ActualCount)
    : Error(
        ErrorCode.ValidationFailed,
        Operator == RuleKind.Not
            ? $"NOT requires exactly 1 condition (got {ActualCount})."
            : $"{Operator} requires at least 2 conditions (got {ActualCount}).");

public sealed record MatchInsideCompoundError()
    : Error(
        ErrorCode.ValidationFailed,
        "MATCH cannot appear inside a compound routing rule.");

public sealed record GeodataRequiredError(IReadOnlySet<GeodataKind> MissingKinds)
    : Error(
        ErrorCode.GeodataRequired,
        $"Required geodata assets are missing: {string.Join(", ", MissingKinds)}.");

// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Error carries only the exit name and opaque SecretReference; never holds or echoes secret material.
public sealed record MissingSecretReferenceError(ProxyName ExitName, SecretReference SecretRef)
    : Error(
        ErrorCode.NotFound,
        $"Missing resolved secret for exit '{ExitName.Value}' ({SecretRef}).");
