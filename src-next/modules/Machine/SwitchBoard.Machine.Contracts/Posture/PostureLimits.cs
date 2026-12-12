namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Bounds on what a posture reading may hold.
/// </summary>
public static class PostureLimits
{
    public const int MaxDetailLength = 240;
    public const int MaxSourceLength = 240;
    public const int MaxVersionLength = 32;
    public const int MaxAccountNameLength = 255;
    public const int MostMembers = 256;
}
