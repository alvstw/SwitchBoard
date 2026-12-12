using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Contracts.Access;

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
internal sealed record ModeRequest(RecoveryMode Mode);
internal sealed record ApprovalRequest(string SeenDigest);
internal sealed record AnchorRequest(string DigestSha256Hex);
internal sealed record IssueRequest(string Label, AccessPermission Permission, DateTimeOffset? ExpiresAtUtc);
internal sealed record RevokeRequest(Guid TokenId);
internal sealed record AuditRequest(long AfterSequence, int Limit);
internal sealed record UserCaTrustResultDto(string Action, string Host, string CaSha256Hex, string KeychainPath, bool Trusted);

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
[JsonSerializable(typeof(ModeRequest))]
[JsonSerializable(typeof(ApprovalRequest))]
[JsonSerializable(typeof(AnchorRequest))]
[JsonSerializable(typeof(IssueRequest))]
[JsonSerializable(typeof(RevokeRequest))]
[JsonSerializable(typeof(AuditRequest))]
[JsonSerializable(typeof(UserCaTrustResultDto))]
[JsonSerializable(typeof(IssuedToken))]
[JsonSerializable(typeof(LoginNonce))]
[JsonSerializable(typeof(PreparedBaselineApprovalDto))]
[JsonSerializable(typeof(NetworkStatusDto))]
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class CliJsonContext : JsonSerializerContext;
