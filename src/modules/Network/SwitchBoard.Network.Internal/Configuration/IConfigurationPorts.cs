using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Internal.Configuration;

/// <summary>
/// Compiles a validated <see cref="NetworkConfiguration"/> aggregate plus in-memory secret material
/// into an opaque <see cref="CompiledEngineConfig"/> payload.
/// Implemented strictly in the dedicated engine compiler adapter.
/// </summary>
public interface IEngineConfigCompiler
{
    Result<CompiledEngineConfig> Compile(
        NetworkConfiguration configuration,
        IReadOnlyDictionary<SecretReference, string> resolvedSecrets,
        NetworkConfiguration? previous = null,
        string? materializedProviderRootPath = null);
}

/// <summary>
/// Independently verifies an untrusted compiled engine configuration payload on the far side of
/// the privileged supervisor boundary before offline engine validation or launch.
/// Implemented strictly in the engine verification adapter.
/// </summary>
public interface IEngineConfigVerifier
{
    UnitResult Verify(
        string compiledPayload,
        string? expectedProviderRootPath = null,
        GuardMode? expectedGuardMode = null);
}

/// <summary>
/// Result of importing a legacy engine configuration into canonical SwitchBoard form with isolated secrets.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts extracted secret payloads in ToString().
public sealed record EngineConfigImportResult(
    NetworkConfiguration Configuration,
    IReadOnlyDictionary<SecretReference, string> ExtractedSecrets,
    IReadOnlyList<string> StrippedManagedKeys,
    IReadOnlyList<string> Warnings)
{
    public override string ToString() =>
        $"EngineConfigImportResult(Exits={Configuration.Exits.Count}, Secrets={ExtractedSecrets.Count}, Stripped={StrippedManagedKeys.Count})";
}

/// <summary>
/// One-time bounded importer translating a legacy engine configuration file into canonical
/// <see cref="NetworkConfiguration"/> plus isolated in-memory secret payloads.
/// Implemented strictly in the dedicated engine compiler adapter.
/// </summary>
public interface IEngineConfigImporter
{
    Result<EngineConfigImportResult> Import(string rawEngineConfig, TimeProvider clock);
}

/// <summary>
/// Persistence boundary for canonical network configuration and immutable revisions.
/// </summary>
public interface INetworkConfigurationRepository
{
    ValueTask<Result<NetworkConfiguration?>> LoadActiveAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveStagedCandidateAsync(
        ConfigRevisionNumber revision,
        NetworkConfiguration configuration,
        ContentDigest payloadDigest,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> PromoteCommittedRevisionAsync(
        ConfigRevisionNumber revision,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Immutable, owner-bound secret version payload stored in isolated secret storage.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts secret payload in ToString().
public sealed record StoredSecretVersion(
    SecretReference SecretId,
    SecretOwnerKind OwnerKind,
    Guid OwnerId,
    string PayloadJson,
    DateTimeOffset CreatedAtUtc)
{
    public override string ToString() => $"StoredSecretVersion({SecretId}, {OwnerKind}, {OwnerId:D})";
}

/// <summary>
/// Immutable stored configuration revision metadata and secret-free canonical snapshot.
/// </summary>
public sealed record StoredConfigRevision(
    long RevisionNumber,
    string CanonicalSnapshotJson,
    string CompiledSha256Hex,
    bool RequiresRestart,
    string CreatedBy,
    string Summary,
    DateTimeOffset CreatedAtUtc,
    bool MaterializedOnRoot);

/// <summary>
/// Singleton revision pointer state tracked atomically with staged apply operations.
/// </summary>
public sealed record ConfigRevisionPointerState(
    long LastRevisionNumber,
    long? ActiveRevisionNumber,
    long? PreviousGoodRevisionNumber);

/// <summary>
/// Durable staged-apply operation record keyed by a domain-generated UUIDv7.
/// </summary>
public sealed record ConfigApplyOperationRecord(
    Guid OperationId,
    long CandidateRevisionNumber,
    long? ExpectedActiveRevisionNumber,
    ConfigApplyOutcome Outcome,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? CompletedAtUtc,
    string? Detail,
    string? ClientRequestKey = null,
    string? CallerIdentifier = null,
    string? RequestPayloadDigestHex = null);

/// <summary>
/// Result of staging a candidate configuration revision before contacting the privileged supervisor.
/// </summary>
public sealed record StagedCandidateResult(
    Guid OperationId,
    long CandidateRevisionNumber,
    long? ExpectedActiveRevisionNumber);

/// <summary>
/// Owner-scoped lookup key for loading a stored secret version.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Every secret lookup names the exact owner kind and owner ID alongside the secret version ID.
public sealed record SecretOwnerLookup(
    SecretReference SecretId,
    SecretOwnerKind OwnerKind,
    Guid OwnerId);

/// <summary>
/// Full durable staged-apply, immutable secret-version, revision-history, and crash-reconciliation store.
/// </summary>
public interface INetworkConfigStore : INetworkConfigurationRepository
{
    ValueTask<Result<ConfigRevisionPointerState>> GetRevisionStateAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<StoredConfigRevision?>> GetRevisionAsync(
        long revisionNumber,
        CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<StoredConfigRevision>>> ListRevisionsAsync(
        int limit = 50,
        CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyDictionary<SecretReference, string>>> LoadSecretsForReferencesAsync(
        IReadOnlyCollection<SecretOwnerLookup> secretReferences,
        CancellationToken cancellationToken = default);

    ValueTask<Result<StagedCandidateResult>> StageCandidateAsync(
        Guid operationId,
        NetworkConfiguration configuration,
        string canonicalSnapshotJson,
        IReadOnlyList<StoredSecretVersion> newSecrets,
        ContentDigest compiledDigest,
        bool requiresRestart,
        string createdBy,
        string summary,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> CompleteApplyOperationAsync(
        Guid operationId,
        ConfigApplyOutcome outcome,
        NetworkConfiguration? promotedConfiguration,
        long? observedActiveRevisionNumber,
        DateTimeOffset completedAtUtc,
        string? detail = null,
        CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<ConfigApplyOperationRecord>>> ListPendingOperationsAsync(
        CancellationToken cancellationToken = default);

    ValueTask<Result<ConfigApplyOperationRecord?>> GetOperationAsync(
        Guid operationId,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<Result<ConfigApplyOperationRecord?>>((ConfigApplyOperationRecord?)null);

    ValueTask<Result<ConfigApplyOperationRecord?>> FindOperationByClientRequestKeyAsync(
        string callerIdentifier,
        string clientRequestKey,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<Result<ConfigApplyOperationRecord?>>((ConfigApplyOperationRecord?)null);

    ValueTask<UnitResult> RecordClientRequestKeyAsync(
        Guid operationId,
        string callerIdentifier,
        string clientRequestKey,
        string requestPayloadDigestHex,
        DateTimeOffset createdAtUtc,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(UnitResult.Success());

    ValueTask<UnitResult> StageRollbackAsync(
        Guid operationId,
        long targetRevisionNumber,
        long? expectedActiveRevisionNumber,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(UnitResult.Success());

    ValueTask<UnitResult> ReconcileActiveRevisionAsync(
        long authoritativeActiveRevisionNumber,
        NetworkConfiguration activeConfiguration,
        long? previousGoodRevisionNumber,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default);

    ValueTask<Result<int>> PruneUnreferencedHistoryAndSecretsAsync(
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Persistence boundary for verified promoted geodata and provider assets (hard cap 196 rows).
/// </summary>
public interface IMaterializedAssetRepository
{
    ValueTask<Result<IReadOnlyList<MaterializedAssetDto>>> ListAllAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<MaterializedAssetDto>>> ListByKindAsync(
        MaterializedAssetKind kind,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> UpsertPromotedAsync(
        MaterializedAssetDto asset,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> DeleteAsync(
        MaterializedAssetKind kind,
        string name,
        CancellationToken cancellationToken = default);
}
