using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// Catalog of pinned upstream engine releases and dual-digest binary verification.
/// </summary>
public interface IEngineBinaryCatalog
{
    EngineReleaseDescriptor GetPinnedRelease(EnginePlatformRid platform);

    IReadOnlyList<EngineReleaseDescriptor> GetAllPinnedReleases();

    UnitResult VerifyBinaryPin(EngineBinaryPin pin, string observedExecutableSha256Hex, long observedExecutableSizeBytes);
}

/// <summary>
/// Live proxy group membership and observed active selection returned by the engine controller via Root.
/// </summary>
public sealed record LiveProxyGroupsSnapshot(
    IReadOnlyDictionary<string, IReadOnlyList<string>> Groups,
    IReadOnlyDictionary<string, string> Selected);

/// <summary>
/// Typed controller operations exposed strictly via Root mediation (never arbitrary paths or inline reloads).
/// </summary>
public interface IEngineControllerGateway
{
    ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken cancellationToken = default);

    async ValueTask<Result<LiveProxyGroupsSnapshot>> ListProxyGroupsDetailedAsync(CancellationToken cancellationToken = default)
    {
        var groups = await ListProxyGroupsAsync(cancellationToken);
        return groups.IsSuccess
            ? new LiveProxyGroupsSnapshot(groups.Value, new Dictionary<string, string>(StringComparer.Ordinal))
            : groups.Error;
    }

    ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken cancellationToken = default);

    ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout, CancellationToken cancellationToken = default);
}

/// <summary>
/// Guard tunnel and ephemeral session DNS boundary owned solely by the privileged supervisor.
/// </summary>
public interface INetworkGuardGateway
{
    ValueTask<UnitResult> ActivateGuardTunnelAsync(
        bool blockIpv6,
        string? sessionDnsTarget,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> UnsealIdempotentlyAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Traffic mode boundary governing system proxy configuration and recovery journal.
/// </summary>
public interface ITrafficModeGateway
{
    ValueTask<UnitResult> ApplySystemProxyAsync(
        int? httpPort,
        int? socksPort,
        IReadOnlyList<string> bypassHosts,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> RestoreSystemProxyAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Unprivileged outbound asset fetcher for geodata and remote proxy/rule providers.
/// </summary>
public interface IExternalAssetFetcher
{
    ValueTask<Result<byte[]>> FetchVerifiedAssetAsync(
        Uri sourceUri,
        string expectedSha256Hex,
        long maxBytes,
        CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlySet<GeodataKind>>> GetInstalledGeodataAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Authoritative runtime status reported by the privileged supervisor over the daemon socket.
/// </summary>
public sealed record SupervisorStatusSnapshot(
    EnginePhase EnginePhase,
    ConfigRevisionPhase RevisionPhase,
    GuardPhase GuardPhase,
    long ActiveRevision,
    long PreviousGoodRevision,
    int? Pid,
    long DroppedPacketCount,
    long EngineGeneration,
    long OperationId,
    long GuardOperationId,
    long? AuditTipSequence,
    string? AuditTipDigestHex,
    string? BaselinePinnedDigestHex,
    EngineFaultKind FaultKind,
    long? InFlightRevision,
    long? LastOutcomeCandidateRevision,
    string? LastOutcomeName,
    string? LastOutcomeDetail);

/// <summary>
/// Materialized geodata entry reported by the privileged supervisor.
/// </summary>
public sealed record SupervisorGeodataEntry(GeodataKind Kind, long SizeBytes, string Sha256Hex);

/// <summary>
/// Outcome of restoring journaled system proxy settings on the privileged supervisor.
/// </summary>
public sealed record SupervisorSystemProxyRestoreResult(
    int RestoredCount,
    int PreservedAdminEditCount,
    int UnresolvedServiceCount);

/// <summary>
/// Complete typed gateway to the privileged supervisor covering lifecycle, revisions, staged assets,
/// guard configuration, system proxy reconciliation, controller calls, and root anchor queries.
/// </summary>
public interface IRootSupervisorGateway : IEngineControllerGateway, INetworkGuardGateway, ITrafficModeGateway
{
    ValueTask<Result<SupervisorStatusSnapshot>> GetStatusAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> StartEngineAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> StopEngineAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> ReloadEngineAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> RestartEngineAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Pre-checks whether a typed canonical revision submission fits within the supervisor IPC frame bound
    /// before staging a durable local operation.
    /// </summary>
    UnitResult ValidateRevisionTransportSize(
        string canonicalSnapshotJson,
        IReadOnlyDictionary<Guid, string>? resolvedSecrets) =>
        UnitResult.Success();

    ValueTask<Result<SupervisorStatusSnapshot>> SubmitRevisionAsync(
        long revision,
        long expectedActiveRevision,
        string contentDigestHex,
        string canonicalSnapshotJson,
        IReadOnlyDictionary<Guid, string>? resolvedSecrets,
        CancellationToken cancellationToken = default);

    ValueTask<Result<SupervisorStatusSnapshot>> RollbackRevisionAsync(
        long? targetRevision,
        CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<SupervisorGeodataEntry>>> GetGeodataStatusAsync(
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> InstallStagedGeodataAsync(
        GeodataKind kind,
        string stagedSourcePath,
        string expectedSha256Hex,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> InstallStagedProviderAsync(
        MaterializedAssetKind kind,
        string fileName,
        string stagedSourcePath,
        string expectedSha256Hex,
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SetGuardConfigAsync(
        GuardMode mode,
        GuardFaultPolicy faultPolicy,
        int faultReleaseTimeoutSeconds,
        bool blockIpv6,
        string? dnsTargetIpv4,
        CancellationToken cancellationToken = default);

    ValueTask<Result<SupervisorSystemProxyRestoreResult>> RestoreSystemProxyDetailedAsync(
        CancellationToken cancellationToken = default);

    ValueTask<Result<(long Sequence, string DigestHex)?>> ReadAuditTipAnchorAsync(
        CancellationToken cancellationToken = default);

    ValueTask<UnitResult> AdvanceAuditTipAnchorAsync(
        long nextSequence,
        string expectedPreviousDigestHex,
        string newTipDigestHex,
        CancellationToken cancellationToken = default);

    ValueTask<Result<string?>> ReadBaselineDigestAnchorAsync(
        CancellationToken cancellationToken = default);
}
