namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>
/// Watched persistence and trust sets monitored for unauthorized change on this Mac.
/// Persisted/answered values are frozen and must never be renumbered.
/// </summary>
public enum WatchedSet
{
    LaunchItems = 1,
    SystemExtensions = 2,
    TrustedCertificates = 3,
    SystemProxy = 4,
    NameResolution = 5,
    Authorization = 6,
    Authentication = 7,
    ManagementProfiles = 8,
}

public enum SetState
{
    NotRead = 1,
    NotApproved = 2,
    AsApproved = 3,
    Changed = 4,
    Unverified = 5,
}

public enum MemberChangeKind
{
    Added = 1,
    Removed = 2,
    Changed = 3,
}
