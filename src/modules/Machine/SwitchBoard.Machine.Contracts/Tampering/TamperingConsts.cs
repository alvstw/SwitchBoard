namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>The limits on what the baseline and a reading of a watched set may hold. What this Mac says is input, and every piece of it has a size.</summary>
public static class TamperingConsts
{
    /// <summary>
    /// The most members a reading of one set holds. A set with more is not read, and is said to be so. No set of
    /// a Mac comes near it: a Mac has a few hundred launch items, and fewer of everything else.
    /// </summary>
    public const int MostMembers = 4096;

    /// <summary>The longest a member's identity may be: a path and a label, and who signed a program.</summary>
    public const int MaxIdentityLength = 2048;

    /// <summary>The length of a fingerprint, and of a digest of the inventory: a SHA-256, in lowercase hexadecimal.</summary>
    public const int DigestLength = 64;

    /// <summary>The longest name of whoever approved a set that is kept. It is the name of a token, or the local operator.</summary>
    public const int MaxApproverLength = 128;

    /// <summary>The longest a reading's detail may be. It is a few words.</summary>
    public const int MaxDetailLength = 240;

    /// <summary>The longest the name of a source may be: a call's name, or a file's path.</summary>
    public const int MaxSourceLength = 240;
}
