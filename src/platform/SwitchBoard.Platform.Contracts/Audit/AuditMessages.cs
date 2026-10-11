using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>
/// Reads the most recent control audit entries, newest first, with how many entries the trail has dropped, when
/// the oldest it still holds occurred, and what the last verification of its chain found.
/// </summary>
public sealed record GetRecentControlAudit(int Limit) : IQuery<ControlAuditTrailDto>;

/// <summary>
/// Verifies the audit trail now: walks it once in the order it was recorded, makes every link again, and
/// answers that it is intact or names the first place it is not. It only reads, and keeps nothing: what a
/// running daemon answers with the trail is what its own daily verification found.
/// </summary>
public sealed record VerifyAuditTrail : IQuery<AuditIntegrityDto>;
