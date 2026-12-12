namespace SwitchBoard.Kernel.Fsm;

/// <summary>
/// Dual clock handed to every pure FSM transition.
/// </summary>
// SECURITY INVARIANT: INV-FSM-MONOTONIC
// All timers, backoffs, cooldowns, streaks, and windows read strictly from MonotonicNow.
public readonly record struct FsmClock(DateTimeOffset UtcNow, TimeSpan MonotonicNow);
