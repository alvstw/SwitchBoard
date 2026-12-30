using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Domain.Routing;

/// <summary>
/// The proxy group chooses its member automatically and does not accept manual selection.
/// </summary>
public sealed record ProxyGroupNotSelectableError(GroupName Group, ProxyGroupKind Kind)
    : Error(
        ErrorCode.BusinessRule,
        $"Proxy group '{Group}' is a {Kind} group and does not accept manual selection.");

/// <summary>
/// Only a declared candidate of a proxy group can be selected in it.
/// </summary>
public sealed record ProxyNotInGroupError(GroupName Group, ProxyName Proxy)
    : Error(
        ErrorCode.BusinessRule,
        $"'{Proxy}' is not a candidate in proxy group '{Group}'.");

/// <summary>
/// Live Global routing selection is only valid while routing mode is Global.
/// </summary>
public sealed record GlobalRoutingInactiveError(RoutingMode CurrentMode)
    : Error(
        ErrorCode.BusinessRule,
        $"Cannot select a live global target while routing mode is {CurrentMode}; switch routing mode to Global first.");

/// <summary>
/// Only a configured proxy group or proxy may be selected as the Global routing target.
/// </summary>
public sealed record GlobalTargetNotFoundError(ProxyName Target)
    : Error(
        ErrorCode.BusinessRule,
        $"'{Target}' is not a configured proxy group or proxy available for Global routing.");
