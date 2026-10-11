namespace SwitchBoard.Platform.Contracts.Audit;

public static class ControlAuditConsts
{
    public const int MaxActorNameLength = 128;
    public const int MaxTargetLength = 256;
    public const int MaxValueLength = 256;
    public const int MaxReasonLength = 512;
    public const int MaxPageSize = 500;

    /// <summary>How many days the trail keeps an entry when no setting says otherwise.</summary>
    public const int DefaultRetentionDays = 365;

    /// <summary>The shortest retention a setting may choose. No setting makes the trail forget sooner.</summary>
    public const int LowestRetentionDays = 30;

    public const int HighestRetentionDays = 3650;

    /// <summary>How many entries the trail holds at most when no setting says otherwise.</summary>
    public const int DefaultCap = 100_000;

    /// <summary>The smallest cap a setting may choose. No setting makes the trail hold fewer.</summary>
    public const int LowestCap = 1_000;

    public const int HighestCap = 1_000_000;

    /// <summary>
    /// How many seconds one verification of a trail at its default cap may take: one walk along a hundred
    /// thousand entries on a real store. A test holds it, and measures what it takes.
    /// </summary>
    public const int VerificationBudgetSeconds = 5;
}
