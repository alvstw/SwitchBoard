using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public static class VerifyAuditTrailHandler
{
    /// <summary>
    /// Has the trail walked once, now, and answers what was found. It reads the store and keeps nothing: what a
    /// daemon answers with the trail is its own upkeep's to write.
    /// </summary>
    public static Task<Result<AuditIntegrityDto, Error>> Handle(
        VerifyAuditTrail query,
        IControlAuditRepository audit,
        TimeProvider timeProvider,
        CancellationToken cancellation) =>
        audit.VerifyAsync(cancellation)
            .Map(integrity => new AuditVerification(integrity, timeProvider.GetUtcNow()).ToDto());
}
