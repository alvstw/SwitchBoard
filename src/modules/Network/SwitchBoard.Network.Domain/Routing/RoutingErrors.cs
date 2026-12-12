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
