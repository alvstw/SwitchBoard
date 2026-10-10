using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Audit;

public sealed record ControlAuditEntryDto(
    Guid Id,
    DateTimeOffset OccurredAt,
    ActorDto Actor,
    ControlActionKind Action,
    string Target,
    string? PreviousValue,
    string? RequestedValue,
    ControlOutcome Outcome,
    string? Reason);
