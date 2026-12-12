namespace SwitchBoard.Kernel.Fsm;

/// <summary>
/// Structured telemetry record emitted on every FSM transition attempt.
/// </summary>
public sealed record FsmTransitionRecord(
    string MachineName,
    string FromState,
    string EventName,
    string ToState,
    DateTimeOffset AtUtc,
    bool Accepted,
    long OperationId = 0,
    long EngineGeneration = 0,
    string? Detail = null);
