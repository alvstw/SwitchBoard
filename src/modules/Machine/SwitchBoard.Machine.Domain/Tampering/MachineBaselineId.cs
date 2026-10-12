using System.Globalization;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// The identity of the baseline. This Mac has one baseline, so there is one identity, and a second could never be
/// anything but a mistake.
/// </summary>
public readonly record struct MachineBaselineId(int Value) : IComparable<MachineBaselineId>
{
    public static MachineBaselineId TheOnly { get; } = new(1);

    public int CompareTo(MachineBaselineId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}
