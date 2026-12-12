using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// UUIDv7 identity of a <see cref="RecoveryPolicy"/> aggregate.
/// </summary>
public readonly record struct RecoveryPolicyId
{
    public Guid Value { get; }

    private RecoveryPolicyId(Guid value) => Value = value;

    public static RecoveryPolicyId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<RecoveryPolicyId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("RecoveryPolicyId must not be empty.", nameof(value))
            : new RecoveryPolicyId(value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// Aggregate root governing this Mac's automatic recovery mode and durable circuit-breaker latch.
/// </summary>
public sealed class RecoveryPolicy
{
    private const int MaxActorLength = 128;

    public RecoveryPolicyId Id { get; }

    public RecoveryMode Mode { get; private set; }

    public bool CircuitTripped { get; private set; }

    public DateTimeOffset UpdatedAtUtc { get; private set; }

    private RecoveryPolicy(
        RecoveryPolicyId id,
        RecoveryMode mode,
        bool circuitTripped,
        DateTimeOffset updatedAtUtc)
    {
        Id = id;
        Mode = mode;
        CircuitTripped = circuitTripped;
        UpdatedAtUtc = updatedAtUtc;
    }

    public static RecoveryPolicy CreateDefault(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        var now = clock.GetUtcNow();
        return new RecoveryPolicy(RecoveryPolicyId.New(clock), RecoveryMode.Off, circuitTripped: false, now);
    }

    // SECURITY INVARIANT: Stored mode values are treated as untrusted input;
    // any unrecognized mode fails closed to RecoveryMode.Off.
    public static RecoveryPolicy Rehydrate(
        RecoveryPolicyId id,
        RecoveryMode mode,
        bool circuitTripped,
        DateTimeOffset updatedAtUtc)
    {
        var safeMode = Enum.IsDefined(mode) ? mode : RecoveryMode.Off;
        return new RecoveryPolicy(id, safeMode, circuitTripped, updatedAtUtc);
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    // CircuitTripped is preserved across Off/Watch mode toggles and blocks re-enabling Auto until explicit ResetCircuit.
    public Result<RecoveryModeChangedEvent> ChangeMode(RecoveryMode mode, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);

        if (!Enum.IsDefined(mode))
        {
            return new InvalidValueError($"Unsupported recovery mode '{mode}'.", nameof(mode));
        }

        if (mode == RecoveryMode.Auto && CircuitTripped)
        {
            return new RecoveryCircuitOpenError(Id);
        }

        var previous = Mode;
        var now = clock.GetUtcNow();
        Mode = mode;
        UpdatedAtUtc = now;

        return new RecoveryModeChangedEvent(Id, previous, mode, CircuitTripped, now);
    }

    public Result<RecoveryCircuitTrippedEvent> TripCircuit(TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);

        if (CircuitTripped)
        {
            return new RecoveryCircuitAlreadyTrippedError(Id);
        }

        var now = clock.GetUtcNow();
        CircuitTripped = true;
        UpdatedAtUtc = now;

        return new RecoveryCircuitTrippedEvent(Id, Mode, now);
    }

    public Result<RecoveryCircuitResetEvent> ResetCircuit(string actor, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);

        if (string.IsNullOrWhiteSpace(actor))
        {
            return new InvalidValueError("Circuit reset actor must not be empty.", nameof(actor));
        }

        var trimmedActor = actor.Trim();
        if (trimmedActor.Length > MaxActorLength)
        {
            return new InvalidValueError($"Circuit reset actor exceeds {MaxActorLength} characters.", nameof(actor));
        }

        foreach (var ch in trimmedActor)
        {
            if (char.IsControl(ch))
            {
                return new InvalidValueError("Circuit reset actor contains disallowed control characters.", nameof(actor));
            }
        }

        if (!CircuitTripped)
        {
            return new RecoveryCircuitNotTrippedError(Id);
        }

        var now = clock.GetUtcNow();
        CircuitTripped = false;
        UpdatedAtUtc = now;

        return new RecoveryCircuitResetEvent(Id, trimmedActor, Mode, now);
    }
}
