using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Domain;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;

namespace SwitchBoard.Network.Domain.Routing;

/// <summary>
/// A named set of proxies of which one carries the traffic routed to the group. The engine owns this state;
/// SwitchBoard holds a snapshot and decides which changes an operator may make to it.
/// </summary>
public sealed class ProxyGroup : AggregateRoot<ProxyName>
{
    public ProxyGroup(ProxyName name, ProxyGroupKind kind, IEnumerable<ProxyName> members, ProxyName? selected)
        : base(name)
    {
        ArgumentNullException.ThrowIfNull(members);

        Kind = kind;
        Members = [.. members];
        Selected = selected;
    }

    public ProxyName Name => Id;

    public ProxyGroupKind Kind { get; }

    public IReadOnlyList<ProxyName> Members { get; }

    public ProxyName? Selected { get; private set; }

    /// <summary>
    /// Only selector groups take an operator's choice. The engine can also pin a member of a fallback or
    /// url-test group, but that overrides its health-based choice until the pin is cleared, so SwitchBoard does
    /// not model it as a plain selection.
    /// </summary>
    public bool AcceptsManualSelection => Kind == ProxyGroupKind.Selector;

    /// <summary>Decides whether an operator may select a member, and if so what changes.</summary>
    public Result<SelectionChange, Error> Select(ProxyName proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);

        if (!AcceptsManualSelection)
        {
            return new ProxyGroupNotSelectableError(Name, Kind);
        }

        if (!Members.Contains(proxy))
        {
            return new ProxyNotInGroupError(Name, proxy);
        }

        var change = new SelectionChange(Name, Selected, proxy);
        Selected = proxy;
        return change;
    }
}
