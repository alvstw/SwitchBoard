using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Internal.Audit;

/// <summary>
/// What the last verification of the audit trail found, for whoever reads the trail. It is kept in memory and
/// made again in every program that starts: the store's daily upkeep writes it, and nothing else does.
/// </summary>
public interface IAuditIntegrityRecord
{
    /// <summary>The last verification that was reached, or nothing before the first.</summary>
    AuditVerification? Last { get; }

    /// <summary>Takes a verification as the last, and answers the one it replaces, or nothing when it is the first.</summary>
    AuditVerification? Replace(AuditVerification verification);
}

/// <summary>One verification of the trail: what it found, and the instant it was reached.</summary>
/// <param name="Integrity">What the walk along the trail found.</param>
/// <param name="At">When it was reached. An entry recorded since is not covered by it.</param>
public sealed record AuditVerification(AuditTrailIntegrity Integrity, DateTimeOffset At);
