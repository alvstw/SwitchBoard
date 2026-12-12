using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Configuration;

public sealed record NetworkConfigurationValidatedEvent(
    NetworkConfigurationId ConfigurationId,
    int ExitCount,
    int ProxyGroupCount,
    int RuleCount,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

public sealed record NetworkConfigurationStagedEvent(
    NetworkConfigurationId ConfigurationId,
    ConfigRevisionNumber RevisionNumber,
    ContentDigest CompiledDigest,
    bool RequiresProcessRestart,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

public sealed record NetworkConfigurationAppliedEvent(
    NetworkConfigurationId ConfigurationId,
    ConfigRevisionNumber RevisionNumber,
    ContentDigest CompiledDigest,
    bool RequiresProcessRestart,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

public sealed record NetworkConfigurationRolledBackEvent(
    NetworkConfigurationId ConfigurationId,
    ConfigRevisionNumber FromRevision,
    ConfigRevisionNumber ToRevision,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);
