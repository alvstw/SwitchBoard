using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Cli;

// Operator payloads deliberately omit actor, permissions of the caller and server-side context.
internal sealed record RollbackRequest(long? TargetRevision, long? ExpectedActiveRevision);
internal sealed record RevisionsRequest(int Limit);
internal sealed record FetchRequest(GeodataKind Kind, Uri SourceUri, string ExpectedSha256Hex, string? PinnedVersion)
{
    public override string ToString() => nameof(FetchRequest);
}

internal sealed record ImportGeodataRequest(GeodataKind Kind, string LocalSourcePath, string ExpectedSha256Hex);
internal sealed record SelectRequest(string GroupName, string ProxyName);
internal sealed record SelectGlobalRequest(string Target);
internal sealed record ModeRequest(RecoveryMode Mode);
internal sealed record ApprovalRequest(string SeenDigest);
internal sealed record AnchorRequest(string DigestSha256Hex);
internal sealed record IssueRequest(string Label, AccessPermission Permission, DateTimeOffset? ExpiresAtUtc);
internal sealed record RevokeRequest(Guid TokenId);
internal sealed record AuditRequest(long AfterSequence, int Limit);
internal sealed record UpdatePreferencesRequest(string TimeZone);
internal sealed record UserCaTrustResultDto(string Action, string Host, string CaSha256Hex, string KeychainPath, bool Trusted);
internal sealed record CaTrustStatusDto(bool Trusted, string Scope, string? CaSha256Hex, string? Detail);
internal sealed record DoctorCheckDto(string Name, string Status, string Detail);
internal sealed record DoctorReportDto(bool Healthy, IReadOnlyList<DoctorCheckDto> Checks);
internal sealed record UpdateDownloadResultDto(
    string Version,
    string Channel,
    string RuntimeIdentifier,
    string FilePath,
    long ZipSizeBytes,
    string ZipSha256Hex,
    string? ReleaseNotesSummary,
    string UpgradeCommand);

// SECURITY INVARIANT: INV-SECRETS-ISOLATED. Configuration, source URIs and one-time
// credentials must never become diagnostics through an implicit ToString().
internal sealed record ConfigRequest(string CanonicalSnapshotJson, string? Summary = null, long? ExpectedActiveRevision = null)
{
    public override string ToString() => nameof(ConfigRequest);
}

internal sealed record ImportRequest(string RawEngineConfigPayload)
{
    public override string ToString() => nameof(ImportRequest);
}

internal sealed record ImportAndApplyRequest(string RawEngineConfigPayload, string Summary,
    long? ExpectedActiveRevision = null, string? ClientRequestKey = null)
{
    public override string ToString() => nameof(ImportAndApplyRequest);
}

internal sealed record SyncRequest(MaterializedAssetKind Kind, string ProviderName, Uri SourceUri, string ExpectedSha256Hex)
{
    public override string ToString() => nameof(SyncRequest);
}

internal sealed record IssuedToken(AccessTokenDto Token, string PlaintextSecret)
{
    public override string ToString() => nameof(IssuedToken);
}

internal sealed record LoginNonce(string Nonce, DateTimeOffset ExpiresAtUtc)
{
    public override string ToString() => nameof(LoginNonce);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    AllowDuplicateProperties = false, MaxDepth = 64, RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(ConfigRequest))]
[JsonSerializable(typeof(ImportRequest))]
[JsonSerializable(typeof(ImportAndApplyRequest))]
[JsonSerializable(typeof(RollbackRequest))]
[JsonSerializable(typeof(RevisionsRequest))]
[JsonSerializable(typeof(FetchRequest))]
[JsonSerializable(typeof(ImportGeodataRequest))]
[JsonSerializable(typeof(SyncRequest))]
[JsonSerializable(typeof(SelectRequest))]
[JsonSerializable(typeof(SelectGlobalRequest))]
[JsonSerializable(typeof(ModeRequest))]
[JsonSerializable(typeof(ApprovalRequest))]
[JsonSerializable(typeof(AnchorRequest))]
[JsonSerializable(typeof(IssueRequest))]
[JsonSerializable(typeof(RevokeRequest))]
[JsonSerializable(typeof(AuditRequest))]
[JsonSerializable(typeof(UpdatePreferencesRequest))]
[JsonSerializable(typeof(UserCaTrustResultDto))]
[JsonSerializable(typeof(CaTrustStatusDto))]
[JsonSerializable(typeof(DoctorCheckDto))]
[JsonSerializable(typeof(DoctorReportDto))]
[JsonSerializable(typeof(UpdateDownloadResultDto))]
[JsonSerializable(typeof(IssuedToken))]
[JsonSerializable(typeof(LoginNonce))]
[JsonSerializable(typeof(PreparedBaselineApprovalDto))]
[JsonSerializable(typeof(MachineTamperingDto))]
[JsonSerializable(typeof(UpdateStatusDto))]
[JsonSerializable(typeof(NetworkStatusDto))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class CliJsonContext : JsonSerializerContext;
