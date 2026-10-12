namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Which approvals a baseline holds: the identity of each set's approval, as the store keys it. Every approval
/// makes a new identity for each set it approves, and none is ever made twice, so a baseline that was approved
/// again since its revision was read has another revision, in this program or in another.
/// </summary>
public sealed class BaselineRevision : IEquatable<BaselineRevision>
{
    private readonly ApprovedSetId[] _approvals;

    internal BaselineRevision(IEnumerable<ApprovedSetId> approvals) => _approvals = [.. approvals.Order()];

    public bool Equals(BaselineRevision? other) => other is not null && _approvals.AsSpan().SequenceEqual(other._approvals);

    public override bool Equals(object? obj) => Equals(obj as BaselineRevision);

    public override int GetHashCode()
    {
        var hash = default(HashCode);
        foreach (var approval in _approvals)
        {
            hash.Add(approval);
        }

        return hash.ToHashCode();
    }

    public override string ToString() => $"a baseline of {_approvals.Length} approved sets";
}
