namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>The limits on what a reading may hold. What this Mac says is input, and every piece of it has a size.</summary>
public static class PostureConsts
{
    /// <summary>The longest a reading's detail may be. It is a few words.</summary>
    public const int MaxDetailLength = 240;

    /// <summary>The longest the name of a source may be: a call's name, or a file's path.</summary>
    public const int MaxSourceLength = 240;

    /// <summary>The longest version a reading holds.</summary>
    public const int MaxVersionLength = 32;

    /// <summary>The longest name of an account a reading holds. macOS allows no longer one.</summary>
    public const int MaxAccountNameLength = 255;

    /// <summary>The most members of a group a reading holds. A group with more is not read.</summary>
    public const int MostMembers = 256;
}
