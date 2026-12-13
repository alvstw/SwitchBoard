using System.Text.Json.Serialization;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.MacOS;

// Wire types are private to this adapter. Root and the daemon share framing, never executable references.
internal sealed record RootStatusResponse(EnginePhase EnginePhase, ConfigRevisionPhase RevisionPhase, GuardPhase GuardPhase,
    long ActiveRevision, long PreviousGoodRevision, int? Pid, long DroppedPacketCount, long EngineGeneration,
    long OperationId, long GuardOperationId, AuditTipAnchor? AuditTip, BaselineDigestAnchor? BaselineDigest,
    RevisionOutcomeRecord? LastOutcome, EngineFaultKind FaultKind, long? InFlightRevision)
{
    public long LkgRevision => LastOutcome?.ActiveRevision ?? 0;
}

internal sealed record AuditTipAnchor(int SchemaVersion, long Sequence, string TipSha256Hex, DateTimeOffset UpdatedAtUtc);

internal sealed record BaselineDigestAnchor(int SchemaVersion, string DigestSha256Hex, string ApprovedByCaller,
    DateTimeOffset ApprovedAtUtc);

internal sealed record RevisionOutcomeRecord(long ActiveRevision, long PreviousGoodRevision, long LastOperationId,
    string LastOutcome, DateTimeOffset UpdatedAtUtc, int SchemaVersion = 1, long? InFlightRevision = null);

internal sealed record ConfigSubmitRevisionRequest(long Revision, long ExpectedActiveRevision, string ContentDigest,
    string CanonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? ResolvedSecrets = null)
{
    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() => $"ConfigSubmitRevisionRequest({Revision})";
}

internal sealed record ConfigRollbackRequest(long? TargetRevision);
internal sealed record GeodataInstallStagedRequest(GeodataKind Kind, string StagedSourcePath, string ExpectedSha256Hex);
internal sealed record GeodataStatusResponse(IReadOnlyList<SupervisorGeodataEntry> Entries);
internal sealed record ProviderInstallStagedRequest(string ProviderKind, string FileName, string StagedSourcePath,
    string ExpectedSha256Hex);
internal sealed record GuardSetConfigRequest(GuardMode Mode, GuardFaultPolicy FaultPolicy,
    int FaultReleaseTimeoutSeconds, bool BlockIpv6, string? DnsTargetIpv4);
internal sealed record SystemProxyApplyRequest(int? HttpPort, int? SocksPort, IReadOnlyList<string> BypassHosts, long Generation);
internal sealed record ProxyService(string LocationId, string ServiceId);
internal sealed record PreservedProxyEdit(ProxyService Service, string Key);
internal sealed record SystemProxyRestoreResponse(int RestoredCount, IReadOnlyList<PreservedProxyEdit> PreservedAdminEdits,
    IReadOnlyList<ProxyService> UnresolvedServices);
internal sealed record AnchorAdvanceAuditTipRequest(long NextSequence, string ExpectedPreviousHashHex, string NewTipHashHex);
internal sealed record EngineControllerSelectProxyRequest(string GroupName, string ProxyName);
internal sealed record EngineControllerTestDelayRequest(string ExitName, string TestUrl, int TimeoutMilliseconds);
internal sealed record EngineControllerVersionResponse(string Version);
internal sealed record EngineControllerProxiesResponse(
    IReadOnlyDictionary<string, IReadOnlyList<string>> Groups,
    IReadOnlyDictionary<string, string>? Selected = null);
internal sealed record EngineControllerDelayResponse(int DelayMilliseconds);

// SECURITY INVARIANT: INV-IPC-BOUNDED
// Match Root's strict camel-case payloads and numeric enums. Only these payloads cross daemon.sock.
[JsonSourceGenerationOptions(AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    MaxDepth = 8, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true)]
[JsonSerializable(typeof(RootStatusResponse))]
[JsonSerializable(typeof(ConfigSubmitRevisionRequest))]
[JsonSerializable(typeof(ConfigRollbackRequest))]
[JsonSerializable(typeof(GeodataInstallStagedRequest))]
[JsonSerializable(typeof(GeodataStatusResponse))]
[JsonSerializable(typeof(ProviderInstallStagedRequest))]
[JsonSerializable(typeof(GuardSetConfigRequest))]
[JsonSerializable(typeof(SystemProxyApplyRequest))]
[JsonSerializable(typeof(SystemProxyRestoreResponse))]
[JsonSerializable(typeof(AnchorAdvanceAuditTipRequest))]
[JsonSerializable(typeof(EngineControllerSelectProxyRequest))]
[JsonSerializable(typeof(EngineControllerTestDelayRequest))]
[JsonSerializable(typeof(EngineControllerVersionResponse))]
[JsonSerializable(typeof(EngineControllerProxiesResponse))]
[JsonSerializable(typeof(EngineControllerDelayResponse))]
[JsonSerializable(typeof(AuditTipAnchor))]
[JsonSerializable(typeof(BaselineDigestAnchor))]
internal sealed partial class RootClientJsonContext : JsonSerializerContext;
