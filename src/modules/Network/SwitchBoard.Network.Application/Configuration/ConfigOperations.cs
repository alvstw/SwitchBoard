using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Application.Configuration;

public sealed partial class NetworkConfigHandlers
{
    public async ValueTask<Result<ConfigRevisionDetailDto>> GetConfigRevisionDetailAsync(
        GetConfigRevisionDetailQuery query, CancellationToken cancellationToken = default)
    {
        var stored = await store.GetRevisionAsync(query.RevisionNumber, cancellationToken);
        if (stored.IsFailure) return stored.Error;
        if (stored.Value is not { } row || row.RevisionNumber != query.RevisionNumber)
            return new NotFoundError("Configuration revision was not retained.");
        var pointers = await store.GetRevisionStateAsync(cancellationToken);
        if (pointers.IsFailure) return pointers.Error;
        // Validate the closed snapshot shape before returning the exact retained bytes and their digest.
        var parsed = CanonicalConfigJsonCodec.DeserializeStored(row.CanonicalSnapshotJson);
        if (parsed.IsFailure) return parsed.Error;
        return new ConfigRevisionDetailDto(row.RevisionNumber, Sha256(row.CanonicalSnapshotJson), row.RequiresRestart,
            row.CreatedBy, row.Summary, row.CreatedAtUtc, row.MaterializedOnRoot,
            row.RevisionNumber == pointers.Value.ActiveRevisionNumber,
            row.RevisionNumber == pointers.Value.PreviousGoodRevisionNumber, row.CanonicalSnapshotJson);
    }

    public async ValueTask<Result<ConfigOperationStatusDto>> GetConfigOperationAsync(
        GetConfigOperationQuery query, CancellationToken cancellationToken = default) =>
        await ReadOperationAsync(await store.GetOperationAsync(query.OperationId, cancellationToken), cancellationToken);

    public async ValueTask<Result<ConfigOperationStatusDto>> GetConfigOperationByKeyAsync(
        GetConfigOperationByKeyQuery query, CancellationToken cancellationToken = default)
    {
        if (!ValidKey(query.ClientRequestKey)) return new InvalidValueError("Invalid client request key.");
        var operation = await store.FindOperationByClientRequestKeyAsync(query.CallerIdentifier, query.ClientRequestKey,
            cancellationToken);
        return await ReadOperationAsync(operation, cancellationToken);
    }

    private async ValueTask<Result<ConfigOperationStatusDto>> ReadOperationAsync(
        Result<ConfigApplyOperationRecord?> read, CancellationToken ct)
    {
        if (read.IsFailure) return read.Error;
        if (read.Value is not { } operation) return new NotFoundError("Configuration operation not found.");
        var pointers = await store.GetRevisionStateAsync(ct);
        if (pointers.IsFailure) return pointers.Error;
        var observation = await supervisor.GetStatusAsync(ct);
        if (observation.IsFailure && observation.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout))
            return observation.Error;
        var status = observation.IsSuccess ? observation.Value : null;
        var candidate = operation.CandidateRevisionNumber;
        var storedOutcome = operation.Outcome;
        var isFinalizing = IsFinalizing(operation.OperationId);
        // Keep exposing Pending until global sync, pruning, event publication, completion audit, and lock release finish.
        var outcome = isFinalizing ? ConfigApplyOutcome.Pending : storedOutcome;
        var pending = outcome == ConfigApplyOutcome.Pending;
        var rollback = false;
        if (pending && status?.InFlightRevision != candidate && storedOutcome == ConfigApplyOutcome.Pending
            || storedOutcome is ConfigApplyOutcome.RolledBack or ConfigApplyOutcome.RollbackFailed)
        {
            var row = await store.GetRevisionAsync(candidate, ct);
            if (row.IsFailure) return row.Error;
            rollback = row.Value?.MaterializedOnRoot == true;
        }
        var livePhase = rollback ? ConfigRevisionPhase.RollingBack
            : status?.InFlightRevision == candidate ? status.RevisionPhase
            : status is not null && status.ActiveRevision == candidate && status.RevisionPhase == ConfigRevisionPhase.Committed
                ? ConfigRevisionPhase.Verifying
            : status is not null && status.LastOutcomeCandidateRevision == candidate
                && status.LastOutcomeName is "RolledBack" or "RollbackFailed"
                ? ConfigRevisionPhase.RollingBack
            : ConfigRevisionPhase.Staging;
        var phase = !pending ? ConfigRevisionPhase.Idle
            : isFinalizing ? storedOutcome switch
            {
                ConfigApplyOutcome.Committed => ConfigRevisionPhase.Verifying,
                ConfigApplyOutcome.RolledBack or ConfigApplyOutcome.RollbackFailed => ConfigRevisionPhase.RollingBack,
                ConfigApplyOutcome.Rejected => ConfigRevisionPhase.Validating,
                _ => livePhase,
            }
            : livePhase;
        var committed = status is null ? pointers.Value.ActiveRevisionNumber : Positive(status.ActiveRevision);
        var effective = status?.InFlightRevision ?? committed;
        var previous = status is null ? pointers.Value.PreviousGoodRevisionNumber : Previous(status);
        var rollingBack = phase == ConfigRevisionPhase.RollingBack
            || outcome is ConfigApplyOutcome.RolledBack or ConfigApplyOutcome.RollbackFailed;
        var rollbackTarget = rollback ? candidate : rollingBack ? operation.ExpectedActiveRevisionNumber : null;
        var failure = outcome is ConfigApplyOutcome.Rejected or ConfigApplyOutcome.RollbackFailed ? outcome.ToString() : null;
        var verified = outcome == ConfigApplyOutcome.Committed && status is
        {
            EnginePhase: EnginePhase.Running,
            InFlightRevision: null
        } && committed == candidate;
        // Only the durable outcome can finish this operation. Another command may already be in flight.
        var version = pending ? (long)phase : (long)ConfigRevisionPhase.RollbackFailed + 1;
        return new ConfigOperationStatusDto(operation.OperationId, version, phase.ToString(), outcome,
            candidate, committed, previous, effective, status?.EngineGeneration ?? 0, rollbackTarget, failure,
            operation.StartedAtUtc, isFinalizing ? null : operation.CompletedAtUtc,
            (int)ConfigRevisionFsm.LiveVerifyWindow.TotalSeconds,
            verified, clock.GetUtcNow(), isFinalizing ? null : operation.Detail);
    }

    private static bool ValidKey(string key) => !string.IsNullOrWhiteSpace(key) && !key.Any(char.IsControl)
        && Encoding.UTF8.GetByteCount(key) <= 128;

    private static string Sha256(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static string ApplyDigest(ApplyNetworkConfigCommand command)
    {
        // Fixed-width hashes frame variable fields. Bind replacement content without persisting it in the key table.
        var input = new StringBuilder("apply|").Append(command.ExpectedActiveRevision?.ToString(CultureInfo.InvariantCulture))
            .Append('|').Append(Sha256(command.CanonicalSnapshotJson)).Append(Sha256(command.Summary));
        foreach (var change in (command.SecretChanges ?? []).OrderBy(c => c.OwnerKind).ThenBy(c => c.OwnerId))
        {
            input.Append('|').Append(change.OwnerKind).Append('|').Append(change.OwnerId.ToString("D"))
                .Append('|').Append(change.Action).Append('|');
            if (change.PayloadJson is not null) input.Append(Sha256(change.PayloadJson));
        }
        if (command.NewSecretPayloads is not null)
            foreach (var (id, payload) in command.NewSecretPayloads.OrderBy(pair => pair.Key))
                input.Append("|version|").Append(id.ToString("D")).Append(Sha256(payload));
        return Sha256(input.ToString());
    }

    private static ConflictError RevisionConflict(long? current) =>
        new($"Active revision changed. currentActiveRevision={current ?? 0}.");

    private async ValueTask<Result<ConfigApplyResultDto?>> ReplayAsync(
        string actor, string key, string digest, CancellationToken ct)
    {
        if (!ValidKey(key)) return new InvalidValueError("Invalid client request key.");
        var existing = await store.FindOperationByClientRequestKeyAsync(actor, key, ct);
        if (existing.IsFailure) return existing.Error;
        if (existing.Value is not { } prior) return (ConfigApplyResultDto?)null;
        if (prior.RequestPayloadDigestHex != digest)
            return new ConflictError("Client request key was already used for a different request.");
        var row = await store.GetRevisionAsync(prior.CandidateRevisionNumber, ct);
        if (row.IsFailure) return row.Error;
        var finalizing = IsFinalizing(prior.OperationId);
        var outcome = finalizing ? ConfigApplyOutcome.Pending : prior.Outcome;
        var active = outcome switch
        {
            ConfigApplyOutcome.Committed => prior.CandidateRevisionNumber,
            ConfigApplyOutcome.RolledBack when row.Value?.MaterializedOnRoot == true => prior.CandidateRevisionNumber,
            _ => prior.ExpectedActiveRevisionNumber ?? 0,
        };
        return new ConfigApplyResultDto(prior.OperationId, prior.CandidateRevisionNumber, active, outcome,
            outcome == ConfigApplyOutcome.RolledBack && row.Value?.MaterializedOnRoot == true
                || row.Value?.RequiresRestart == true, finalizing ? null : prior.Detail, []);
    }

    private async ValueTask<UnitResult> BindRequestAsync(Guid operation, string actor, string? key, string? digest,
        long? stagedBase, long? expected)
    {
        // After staging, finish binding or reject the undispatched operation even if the caller disconnected.
        if (expected.HasValue && expected != (stagedBase ?? 0))
            return await RejectAsync(RevisionConflict(stagedBase));
        if (key is null) return UnitResult.Success();
        var bound = await store.RecordClientRequestKeyAsync(operation, actor, key, digest!, clock.GetUtcNow(),
            CancellationToken.None);
        return bound.IsFailure ? await RejectAsync(bound.Error) : UnitResult.Success();

        async ValueTask<UnitResult> RejectAsync(Error reason)
        {
            var rejected = await store.CompleteApplyOperationAsync(operation, ConfigApplyOutcome.Rejected, null,
                stagedBase, clock.GetUtcNow(), cancellationToken: CancellationToken.None);
            return rejected.IsFailure ? rejected.Error : reason;
        }
    }
}
