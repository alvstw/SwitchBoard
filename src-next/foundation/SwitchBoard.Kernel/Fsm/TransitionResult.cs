namespace SwitchBoard.Kernel.Fsm;

/// <summary>
/// Result of one pure total FSM transition: next state, ordered effects, and transition record.
/// </summary>
public sealed record TransitionResult<TState, TEffect>(
    TState NextState,
    IReadOnlyList<TEffect> Effects,
    FsmTransitionRecord Record)
{
    public bool Accepted => Record.Accepted;

    public static TransitionResult<TState, TEffect> Accept(
        string machineName,
        string fromState,
        string eventName,
        string toState,
        TState nextState,
        IReadOnlyList<TEffect> effects,
        FsmClock clock,
        long operationId = 0,
        long engineGeneration = 0,
        string? detail = null) =>
        new(
            nextState,
            effects,
            new FsmTransitionRecord(
                machineName,
                fromState,
                eventName,
                toState,
                clock.UtcNow,
                Accepted: true,
                OperationId: operationId,
                EngineGeneration: engineGeneration,
                Detail: detail));

    public static TransitionResult<TState, TEffect> Reject(
        string machineName,
        string currentState,
        string eventName,
        TState unchangedState,
        FsmClock clock,
        long operationId = 0,
        long engineGeneration = 0,
        string? detail = null) =>
        new(
            unchangedState,
            Array.Empty<TEffect>(),
            new FsmTransitionRecord(
                machineName,
                currentState,
                eventName,
                currentState,
                clock.UtcNow,
                Accepted: false,
                OperationId: operationId,
                EngineGeneration: engineGeneration,
                Detail: detail));
}
