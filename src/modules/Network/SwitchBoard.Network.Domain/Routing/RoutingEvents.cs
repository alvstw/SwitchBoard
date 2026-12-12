using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Domain.Routing;

/// <summary>
/// Past-tense domain event emitted when a proxy group selects a new active candidate.
/// </summary>
public sealed record ProxySelectedEvent(
    ProxyGroupId GroupId,
    GroupName Group,
    ProxyName PreviousProxy,
    ProxyName SelectedProxy,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
