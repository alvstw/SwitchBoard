
namespace SwitchBoard.Platform.Contracts.Audit;

public sealed record ControlAuditEntryDto(
    Guid Id,
    DateTimeOffset OccurredAt,
    ActorDto Actor,
    ControlActionKind Action,
    string Target,
    string? PreviousValue,
    string? RequestedValue,
    ControlOutcome Outcome,
    string? Reason,
    Guid? RequestId = null,
    Guid? OperationId = null,
    int EncodingVersion = 1);
