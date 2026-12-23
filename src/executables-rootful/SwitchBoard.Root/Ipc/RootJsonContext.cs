using System.Text.Json.Serialization;
using SwitchBoard.Root.Anchors;
using SwitchBoard.Root.Storage;
using SwitchBoard.Root.Updates;

namespace SwitchBoard.Root.Ipc;

// SECURITY INVARIANT: INV-IPC-BOUNDED
[JsonSourceGenerationOptions(AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    MaxDepth = 8, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true)]
[JsonSerializable(typeof(EmptyRequest))]
[JsonSerializable(typeof(RootStatusResponse))]
[JsonSerializable(typeof(ConfigSubmitRevisionRequest))]
[JsonSerializable(typeof(ConfigRollbackRequest))]
[JsonSerializable(typeof(GeodataInstallStagedRequest))]
[JsonSerializable(typeof(GeodataStatusResponse))]
[JsonSerializable(typeof(ProviderInstallStagedRequest))]
[JsonSerializable(typeof(SystemProxyRestoreResponse))]
[JsonSerializable(typeof(AnchorAdvanceAuditTipRequest))]
[JsonSerializable(typeof(AnchorApproveBaselineDigestRequest))]
[JsonSerializable(typeof(EngineControllerSelectProxyRequest))]
[JsonSerializable(typeof(EngineControllerTestDelayRequest))]
[JsonSerializable(typeof(EngineControllerVersionResponse))]
[JsonSerializable(typeof(EngineControllerProxiesResponse))]
[JsonSerializable(typeof(EngineControllerDelayResponse))]
[JsonSerializable(typeof(AuditTipAnchor))]
[JsonSerializable(typeof(BaselineDigestAnchor))]
[JsonSerializable(typeof(RevisionOutcomeRecord))]
[JsonSerializable(typeof(EngineRunStateRecord))]
[JsonSerializable(typeof(GeodataVerificationRecord))]
[JsonSerializable(typeof(EngineBinaryDocument))]
[JsonSerializable(typeof(ReleaseState))]
internal sealed partial class RootJsonContext : JsonSerializerContext;
