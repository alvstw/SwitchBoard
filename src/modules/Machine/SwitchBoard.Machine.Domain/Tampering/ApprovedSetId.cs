namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// The identity of one approval of one watched set, as the store keys it: a UUID of version 7, made from the
/// instant it was approved. A set approved again is a new approval of it, with a new identity.
/// </summary>
public readonly record struct ApprovedSetId(Guid Value) : IComparable<ApprovedSetId>
{
    private const string Format = "D";

    public static ApprovedSetId New(DateTimeOffset at) => new(Guid.CreateVersion7(at));

    public int CompareTo(ApprovedSetId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(Format);
}
