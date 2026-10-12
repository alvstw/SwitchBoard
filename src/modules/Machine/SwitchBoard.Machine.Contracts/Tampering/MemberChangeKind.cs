namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>How a member differs from what was approved. Values are answered; never renumber them.</summary>
public enum MemberChangeKind
{
    /// <summary>It is there now, and was not approved.</summary>
    Added = 1,

    /// <summary>It was approved, and is not there now.</summary>
    Removed = 2,

    /// <summary>It is there under the identity that was approved, and what it is made of is not what was approved.</summary>
    Changed = 3,
}
