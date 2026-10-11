using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;

namespace SwitchBoard.Network.Domain.Routing;

// The business rules of the Routing context, each as its own error type.

/// <summary>The group chooses its member itself and does not take an operator's selection.</summary>
public sealed record ProxyGroupNotSelectableError(ProxyName Group, ProxyGroupKind Kind)
    : BusinessRuleError($"Proxy group '{Group}' is a {Kind} group and does not take a manual selection.");

/// <summary>Only a member of a group can be selected in it.</summary>
public sealed record ProxyNotInGroupError(ProxyName Group, ProxyName Proxy)
    : BusinessRuleError($"'{Proxy}' is not a member of proxy group '{Group}'.");

/// <summary>
/// The engine refused a selection SwitchBoard considered valid, which means the engine's state changed between
/// reading the group and applying the change.
/// </summary>
public sealed record ProxySelectionRefusedError(ProxyName Group, ProxyName Proxy)
    : BusinessRuleError($"The engine refused to select '{Proxy}' in proxy group '{Group}'.");
