namespace SwitchBoard.Network.Domain.Routing;

/// <summary>The decision that results from an operator choosing a member of a proxy group.</summary>
public sealed record SelectionChange(ProxyName Group, ProxyName? Previous, ProxyName Current)
{
    /// <summary>The chosen member was already the selection, so the engine has nothing to change.</summary>
    public bool IsNoOp => Previous == Current;

    /// <summary>The fact to publish once the engine has adopted the change.</summary>
    public ProxySelected ToEvent(DateTimeOffset occurredAt) => new(Group.Value, Previous?.Value, Current.Value, occurredAt);
}
