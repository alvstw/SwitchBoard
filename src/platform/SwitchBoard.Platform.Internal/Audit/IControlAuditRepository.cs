using SwitchBoard.Kernel;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Internal.Audit;

/// <summary>
/// Durable retention and chain-head snapshot for the audit trail.
/// </summary>
public sealed record AuditStoreState(
    long TipSequence,
    AuditDigest TipDigest,
    long DroppedWithinFloorCount,
    long? LastDroppedSequence,
    AuditDigest? LastDroppedDigest,
    long? LastAnchoredSequence = null);

public interface IControlAuditRepository
{
    ValueTask<Result<(long Sequence, AuditDigest Digest)>> GetTipAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<AuditStoreState>> GetStateAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken = default);

    ValueTask<UnitResult> RecordAnchoredSequenceAsync(long anchoredSequence, CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<ControlAuditEntry>>> QueryAsync(
        long afterSequence,
        int limit,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Streams all retained audit rows ordered by ascending sequence for O(1)-memory cryptographic verification.
    /// </summary>
    IAsyncEnumerable<Result<ControlAuditEntry>> StreamOrderedAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Applies the 90-day retention policy, 7-day floor, and 50,000-row hard cap, updating dropped-floor accounting.
    /// </summary>
    ValueTask<Result<int>> EnforceRetentionAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken = default);
}
