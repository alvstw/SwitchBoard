using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// How much the platform keeps of what grows in the store. Each value has a range, and a program that is given
/// one outside it does not start. The program that trims the store binds this; the others have no use for it.
/// </summary>
public sealed class RetentionOptions
{
    public const string SectionName = "Platform:Retention";

    /// <summary>
    /// How many days the audit trail keeps an entry, from <see cref="ControlAuditConsts.LowestRetentionDays"/>
    /// to <see cref="ControlAuditConsts.HighestRetentionDays"/>.
    /// </summary>
    public int AuditDays { get; set; } = ControlAuditConsts.DefaultRetentionDays;

    /// <summary>
    /// How many entries the audit trail holds at most, from <see cref="ControlAuditConsts.LowestCap"/> to
    /// <see cref="ControlAuditConsts.HighestCap"/>. Whichever of the two limits is reached first decides.
    /// </summary>
    public int AuditEntries { get; set; } = ControlAuditConsts.DefaultCap;

    /// <summary>
    /// How many days an access token is kept after the instant it expired or was revoked, from
    /// <see cref="AccessTokenConsts.LowestDeadRetentionDays"/> to <see cref="AccessTokenConsts.HighestDeadRetentionDays"/>.
    /// </summary>
    public int DeadTokenDays { get; set; } = AccessTokenConsts.DefaultDeadRetentionDays;
}
