namespace SwitchBoard.Platform.Contracts.Access;

public static class AccessTokenConsts
{
    public const int MaxNameLength = 64;

    /// <summary>How many days a token is kept after it expired or was revoked, when no setting says otherwise.</summary>
    public const int DefaultDeadRetentionDays = 90;

    public const int LowestDeadRetentionDays = 1;

    public const int HighestDeadRetentionDays = 365;
}
