using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Preferences;

namespace SwitchBoard.Daemon.Http;

internal sealed record ErrorResponse(ErrorCode Code, string Message);
internal sealed record HealthResponse(string Status);
internal sealed record LoginRequest(string Nonce)
{
    public override string ToString() => "LoginRequest([REDACTED])";
}

// The wire shapes deliberately have no actor, control context or caller permission fields.
internal sealed record EmptyRequest;
internal sealed record IssueTokenRequest(string Label, AccessPermission Permission, DateTimeOffset? ExpiresAtUtc = null);
internal sealed record RevokeTokenRequest(Guid TokenId);
internal sealed record ValidateConfigRequest(string CanonicalSnapshotJson,
    IReadOnlyDictionary<Guid, string>? NewSecretPayloads = null,
    IReadOnlyList<SecretChangeDto>? SecretChanges = null)
{
    public override string ToString() => "ValidateConfigRequest([REDACTED])";
}
internal sealed record ApplyConfigRequest(string CanonicalSnapshotJson, string Summary,
    IReadOnlyDictionary<Guid, string>? NewSecretPayloads = null, long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null, IReadOnlyList<SecretChangeDto>? SecretChanges = null)
{
    public override string ToString() => "ApplyConfigRequest([REDACTED])";
}
internal sealed record ImportConfigRequest(string RawEngineConfigPayload)
{
    public override string ToString() => "ImportConfigRequest([REDACTED])";
}
internal sealed record ImportAndApplyConfigRequest(string RawEngineConfigPayload, string Summary,
    long? ExpectedActiveRevision = null, string? ClientRequestKey = null)
{
    public override string ToString() => "ImportAndApplyConfigRequest([REDACTED])";
}
internal sealed record RollbackRequest(long? TargetRevision = null, long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null);
internal sealed record FetchRequest(GeodataKind Kind, Uri SourceUri, string ExpectedSha256Hex, string? PinnedVersion = null);
internal sealed record ImportRequest(GeodataKind Kind, string LocalSourcePath, string ExpectedSha256Hex);
internal sealed record SyncRequest(MaterializedAssetKind Kind, string ProviderName, Uri SourceUri, string ExpectedSha256Hex);
internal sealed record SelectRequest(string ProxyName);
internal sealed record ControlSelectRequest(string GroupName, string ProxyName);
internal sealed record SelectGlobalTargetRequest(string Target);
internal sealed record ModeRequest(RecoveryMode Mode);
internal sealed record ApprovalRequest(string SeenDigest);
internal sealed record UpdatePreferencesRequest(string TimeZone);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true, AllowDuplicateProperties = false, MaxDepth = 32,
    RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(LoginRequest))]
[JsonSerializable(typeof(IdentityResponse))]
[JsonSerializable(typeof(EmptyRequest))]
[JsonSerializable(typeof(IssueTokenRequest))]
[JsonSerializable(typeof(RevokeTokenRequest))]
[JsonSerializable(typeof(ValidateConfigRequest))]
[JsonSerializable(typeof(ApplyConfigRequest))]
[JsonSerializable(typeof(ImportConfigRequest))]
[JsonSerializable(typeof(ImportAndApplyConfigRequest))]
[JsonSerializable(typeof(RollbackRequest))]
[JsonSerializable(typeof(FetchRequest))]
[JsonSerializable(typeof(ImportRequest))]
[JsonSerializable(typeof(SyncRequest))]
[JsonSerializable(typeof(SelectRequest))]
[JsonSerializable(typeof(ControlSelectRequest))]
[JsonSerializable(typeof(SelectGlobalTargetRequest))]
[JsonSerializable(typeof(ModeRequest))]
[JsonSerializable(typeof(ApprovalRequest))]
[JsonSerializable(typeof(UpdatePreferencesRequest))]
[JsonSerializable(typeof(UserPreferencesDto))]
[JsonSerializable(typeof(TestExitDelayCommand))]
[JsonSerializable(typeof(QueryAuditLogQuery))]
[JsonSerializable(typeof(ListConfigRevisionsQuery))]
[JsonSerializable(typeof(IReadOnlyList<AccessTokenDto>))]
[JsonSerializable(typeof(IssuedAccessTokenDto))]
[JsonSerializable(typeof(IssuedLoginNonceDto))]
[JsonSerializable(typeof(AuditQueryResultDto))]
[JsonSerializable(typeof(AuditVerificationResultDto))]
[JsonSerializable(typeof(UpdateStatusDto))]
[JsonSerializable(typeof(IReadOnlyList<FsmTransitionRecord>))]
[JsonSerializable(typeof(StreamWatermarkDto))]
[JsonSerializable(typeof(StreamConnected))]
[JsonSerializable(typeof(StreamResync))]
[JsonSerializable(typeof(StreamEventData))]
[JsonSerializable(typeof(AuditSummary))]
[JsonSerializable(typeof(RouteSummary))]
[JsonSerializable(typeof(RevisionSummary[]))]
[JsonSerializable(typeof(ValidationResponse))]
[JsonSerializable(typeof(ConfigRevisionDetailDto))]
[JsonSerializable(typeof(ConfigOperationStatusDto))]
[JsonSerializable(typeof(RoutingMapSnapshotDto))]
[JsonSerializable(typeof(SelectProxyResultDto))]
[JsonSerializable(typeof(GlobalRoutingStateDto))]
[JsonSerializable(typeof(SelectGlobalTargetResultDto))]
[JsonSerializable(typeof(RouteTraceRequestDto))]
[JsonSerializable(typeof(RouteTraceResultDto))]
[JsonSerializable(typeof(NetworkStatusDto))]
[JsonSerializable(typeof(NetworkConfigSummaryDto))]
[JsonSerializable(typeof(IReadOnlyList<ConfigRevisionSummaryDto>))]
[JsonSerializable(typeof(ConfigValidationResultDto))]
[JsonSerializable(typeof(ConfigImportPreviewDto))]
[JsonSerializable(typeof(ConfigApplyResultDto))]
[JsonSerializable(typeof(GeodataStatusDto))]
[JsonSerializable(typeof(ProvidersStatusDto))]
[JsonSerializable(typeof(MaterializedAssetDto))]
[JsonSerializable(typeof(IReadOnlyList<ProxyGroupSummaryDto>))]
[JsonSerializable(typeof(RecoveryStatusDto))]
[JsonSerializable(typeof(GuardStatusDto))]
[JsonSerializable(typeof(RouteSurveyDto))]
[JsonSerializable(typeof(LeakAuditResultDto))]
[JsonSerializable(typeof(MachinePostureDto))]
[JsonSerializable(typeof(MachineTamperingDto))]
[JsonSerializable(typeof(WatchedSetMembersDto))]
[JsonSerializable(typeof(PreparedBaselineApprovalDto))]
[JsonSerializable(typeof(int))]
internal sealed partial class DaemonHttpJsonContext : JsonSerializerContext
{
    internal static JsonTypeInfo<T> For<T>() =>
        Default.GetTypeInfo(typeof(T)) as JsonTypeInfo<T> ?? throw new InvalidOperationException("Missing daemon JSON contract.");
}
