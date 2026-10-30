using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>
/// Tells the Audit context that a control action was attempted and how it ended. Sent by the audit middleware
/// for every control command; no other code writes audit entries.
/// </summary>
public sealed record RecordControlAction(
    ActorDto Actor,
    ControlActionKind Kind,
    string Target,
    string? PreviousValue,
    string? RequestedValue,
    ControlOutcome Outcome,
    string? Reason,
    Guid? RequestId = null,
    Guid? OperationId = null);
