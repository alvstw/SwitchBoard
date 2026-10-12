namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>The identity of one approved member, as the store keys it: a UUID of version 7, made from the instant it was approved.</summary>
public readonly record struct ApprovedMemberId(Guid Value) : IComparable<ApprovedMemberId>
{
    private const string Format = "D";

    /// <summary>Creates a time-ordered identity, so that members sort by when they were approved.</summary>
    public static ApprovedMemberId New(DateTimeOffset at) => new(Guid.CreateVersion7(at));

    public int CompareTo(ApprovedMemberId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(Format);
}
