using System.Globalization;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The identity of the recovery policy. This Mac has one policy, so there is one identity, and a second row
/// could never be anything but a mistake.
/// </summary>
public readonly record struct RecoveryPolicyId(int Value) : IComparable<RecoveryPolicyId>
{
    public static RecoveryPolicyId TheOnly { get; } = new(1);

    public int CompareTo(RecoveryPolicyId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}
