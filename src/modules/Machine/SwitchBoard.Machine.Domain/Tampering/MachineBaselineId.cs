using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// UUIDv7 identity of a <see cref="MachineBaseline"/> aggregate.
/// </summary>
public readonly record struct MachineBaselineId : IComparable<MachineBaselineId>
{
    private MachineBaselineId(Guid value) => Value = value;

    public Guid Value { get; }

    public static MachineBaselineId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static MachineBaselineId New(DateTimeOffset utcTimestamp) => new(EntityId.NewGuidV7(utcTimestamp));

    public static Result<MachineBaselineId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("MachineBaselineId must not be empty.", nameof(value))
            : new MachineBaselineId(value);

    public int CompareTo(MachineBaselineId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString("D");
}
