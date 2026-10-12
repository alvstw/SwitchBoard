namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>What a watched set comes to, held against the baseline. Values are answered; never renumber them.</summary>
public enum SetState
{
    /// <summary>It could not be read. Nothing is said of it against the baseline: not that it is as approved, and not that it changed.</summary>
    NotRead = 1,

    /// <summary>It was read, and nobody has approved it yet. What is there is listed, and nothing is a change.</summary>
    NotApproved = 2,

    /// <summary>It was read, and it holds exactly the members that were approved.</summary>
    AsApproved = 3,

    /// <summary>
    /// It was read, and a member was added, removed, or changed since it was approved. A change is shown wherever
    /// it is seen: this is how it stands on a version of macOS its source was not verified on as well, and the
    /// set then says that it is unverified.
    /// </summary>
    Changed = 4,

    /// <summary>
    /// It holds exactly the members that were approved, as read on a version of macOS its source was not verified
    /// on, or where the version could not be told. There a file or a call may mean something else than it did,
    /// so it is shown for what it is and is never counted as approved.
    /// </summary>
    Unverified = 5,
}
