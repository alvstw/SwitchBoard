using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Domain.Routing;

/// <summary>
/// UUIDv7 identity of a <see cref="ProxyGroup"/> aggregate.
/// </summary>
public readonly record struct ProxyGroupId
{
    public Guid Value { get; }

    private ProxyGroupId(Guid value) => Value = value;

    public static ProxyGroupId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<ProxyGroupId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("ProxyGroupId must not be empty.", nameof(value))
            : new ProxyGroupId(value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// Aggregate root governing candidate membership and manual proxy selection for a routing group.
/// </summary>
public sealed class ProxyGroup
{
    public ProxyGroupId Id { get; }

    public GroupName Name { get; }

    public ProxyGroupKind Kind { get; }

    public IReadOnlyList<ProxyName> Candidates { get; }

    public ProxyName SelectedProxy { get; private set; }

    public bool AcceptsManualSelection => Kind == ProxyGroupKind.Select;

    private ProxyGroup(
        ProxyGroupId id,
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName> candidates,
        ProxyName selectedProxy)
    {
        Id = id;
        Name = name;
        Kind = kind;
        Candidates = candidates;
        SelectedProxy = selectedProxy;
    }

    public static Result<ProxyGroup> Create(
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName> candidates,
        ProxyName selectedProxy,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return ValidateAndBuild(ProxyGroupId.New(clock), name, kind, candidates, selectedProxy);
    }

    public static Result<ProxyGroup> Rehydrate(
        ProxyGroupId id,
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName> candidates,
        ProxyName selectedProxy)
    {
        if (id.Value == Guid.Empty)
        {
            return new InvalidValueError("ProxyGroupId must not be empty.", nameof(id));
        }

        return ValidateAndBuild(id, name, kind, candidates, selectedProxy);
    }

    public Result<ProxySelectedEvent> Select(ProxyName candidate, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(clock);

        if (!AcceptsManualSelection)
        {
            return new ProxyGroupNotSelectableError(Name, Kind);
        }

        if (!ContainsCandidate(candidate))
        {
            return new ProxyNotInGroupError(Name, candidate);
        }

        var previous = SelectedProxy;
        SelectedProxy = candidate;
        return new ProxySelectedEvent(Id, Name, previous, candidate, clock.GetUtcNow());
    }

    private bool ContainsCandidate(ProxyName candidate)
    {
        foreach (var existing in Candidates)
        {
            if (string.Equals(existing.Value, candidate.Value, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static Result<ProxyGroup> ValidateAndBuild(
        ProxyGroupId id,
        GroupName name,
        ProxyGroupKind kind,
        IReadOnlyList<ProxyName> candidates,
        ProxyName selectedProxy)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(candidates);
        ArgumentNullException.ThrowIfNull(selectedProxy);

        if (!Enum.IsDefined(kind))
        {
            return new InvalidValueError("Unsupported proxy group kind.", nameof(kind));
        }

        if (candidates.Count == 0)
        {
            return new InvalidValueError("ProxyGroup must contain at least one candidate.", nameof(candidates));
        }

        var copy = new ProxyName[candidates.Count];
        var containsSelected = false;
        for (var i = 0; i < candidates.Count; i++)
        {
            var candidate = candidates[i];
            if (candidate is null)
            {
                return new InvalidValueError($"Candidate at index {i} must not be null.", nameof(candidates));
            }

            if (string.Equals(candidate.Value, selectedProxy.Value, StringComparison.Ordinal))
            {
                containsSelected = true;
            }

            copy[i] = candidate;
        }

        if (!containsSelected)
        {
            return new ProxyNotInGroupError(name, selectedProxy);
        }

        return new ProxyGroup(id, name, kind, copy, selectedProxy);
    }
}
