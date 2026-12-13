using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Ipc;

public sealed record EmptyRequest;

public sealed record RootStatusResponse(EnginePhase EnginePhase, ConfigRevisionPhase RevisionPhase, GuardPhase GuardPhase,
    long ActiveRevision, long PreviousGoodRevision, int? Pid, long DroppedPacketCount, long EngineGeneration,
    long OperationId, long GuardOperationId, AuditTipAnchor? AuditTip, BaselineDigestAnchor? BaselineDigest,
    RevisionOutcomeRecord? LastOutcome, EngineFaultKind FaultKind, long? InFlightRevision)
{
    public long LkgRevision => LastOutcome?.ActiveRevision ?? 0;
}

public sealed record ConfigSubmitRevisionRequest(long Revision, long ExpectedActiveRevision, string ContentDigest,
    string CanonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? ResolvedSecrets = null)
{
    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() => $"ConfigSubmitRevisionRequest({Revision})";
}

public sealed record ConfigRollbackRequest(long? TargetRevision = null);
public sealed record GeodataInstallStagedRequest(GeodataKind Kind, string StagedSourcePath, string ExpectedSha256Hex);
public sealed record GeodataStatusEntry(GeodataKind Kind, long SizeBytes, string Sha256Hex);
public sealed record GeodataStatusResponse(IReadOnlyList<GeodataStatusEntry> Entries);
public sealed record ProviderInstallStagedRequest(string ProviderKind, string FileName, string StagedSourcePath,
    string ExpectedSha256Hex);
public sealed record GuardSetConfigRequest(GuardMode Mode, GuardFaultPolicy FaultPolicy = GuardFaultPolicy.HoldUntilUnseal,
    int FaultReleaseTimeoutSeconds = 30, bool BlockIpv6 = true, string? DnsTargetIpv4 = null);
public sealed record SystemProxyApplyRequest(int? HttpPort, int? SocksPort, string[] BypassHosts, long Generation);
public sealed record SystemProxyRestoreResponse(int RestoredCount, IReadOnlyList<PreservedProxyEdit> PreservedAdminEdits,
    IReadOnlyList<ProxyService> UnresolvedServices);
public sealed record AnchorAdvanceAuditTipRequest(long NextSequence, string ExpectedPreviousHashHex, string NewTipHashHex);
public sealed record AnchorApproveBaselineDigestRequest(string DigestSha256Hex);
public sealed record EngineControllerSelectProxyRequest(string GroupName, string ProxyName);
public sealed record EngineControllerTestDelayRequest(string ExitName, string TestUrl, int TimeoutMilliseconds);
public sealed record EngineControllerVersionResponse(string Version);
public sealed record EngineControllerProxiesResponse(
    IReadOnlyDictionary<string, IReadOnlyList<string>> Groups,
    IReadOnlyDictionary<string, string>? Selected = null);
public sealed record EngineControllerDelayResponse(int DelayMilliseconds);
