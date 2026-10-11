using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>
/// The last verification of the trail, kept where a query can have it without walking the trail again. It is
/// replaced whole; a reader gets one verification or the next, never a mixture.
/// </summary>
internal sealed class AuditIntegrityRecord : IAuditIntegrityRecord
{
    private AuditVerification? _last;

    public AuditVerification? Last => Volatile.Read(ref _last);

    public AuditVerification? Replace(AuditVerification verification)
    {
        ArgumentNullException.ThrowIfNull(verification);

        return Interlocked.Exchange(ref _last, verification);
    }
}
