namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>
/// Bounds on what a baseline and a reading of a watched set may hold.
/// </summary>
public static class TamperingLimits
{
    public const int MostMembers = 4096;
    public const int MaxIdentityLength = 2048;
    public const int DigestLength = 64;
    public const int MaxApproverLength = 128;
    public const int MaxDetailLength = 240;
    public const int MaxSourceLength = 240;
    public const int DefaultMembersPageLimit = 200;
    public const int MaxMembersPageLimit = 500;
}
