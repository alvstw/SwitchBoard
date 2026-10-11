namespace SwitchBoard.Platform.Domain.Audit;

public readonly record struct ControlAuditEntryId(Guid Value) : IComparable<ControlAuditEntryId>
{
    /// <summary>Creates a time-ordered identity so entries sort by when they were recorded.</summary>
    public static ControlAuditEntryId New(DateTimeOffset now) => new(Guid.CreateVersion7(now));

    public int CompareTo(ControlAuditEntryId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString("N");
}
