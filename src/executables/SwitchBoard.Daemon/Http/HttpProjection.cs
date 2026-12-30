using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Http;

internal sealed record AuditEntrySummary(long Sequence, DateTimeOffset OccurredAtUtc, ControlActionKind ActionKind,
    string TargetCategory, bool Succeeded);

internal sealed record AuditSummary(IReadOnlyList<AuditEntrySummary> Entries, long TipSequence,
    long DroppedWithinFloorCount, bool RootAnchorAvailable, StreamWatermarkDto StreamWatermark);

internal sealed record RouteSummary(DateTimeOffset ObservedAtUtc, bool? PrimaryInterfacePresent, bool HasDefaultIpv4,
    bool HasDefaultIpv6, bool? HasTunnelRoute, int RouteCount, bool Truncated, IReadOnlyList<ObservedRouteDto>? Routes,
    StreamWatermarkDto StreamWatermark);

internal sealed record RevisionSummary(long RevisionNumber, bool RequiresRestart, string? CreatedBy, string Summary,
    DateTimeOffset CreatedAtUtc, bool MaterializedOnRoot, bool IsActive, bool IsPreviousGood);

internal sealed record ValidationResponse(bool Valid, bool RequiresRestart,
    IReadOnlyList<string> Warnings, IReadOnlyList<string> Errors);

// Capture the cursor before the read. An overlapping change may be replayed, but cannot be skipped.
internal sealed class HttpProjection(AccessPermission permission, StreamWatermarkDto watermark)
{
    private readonly bool _full = permission == AccessPermission.Administer;

    internal static string Json<T>(T value) => JsonSerializer.Serialize(value, DaemonHttpJsonContext.For<T>());

    internal string Snapshot<T>(T value)
    {
        var snapshot = JsonSerializer.SerializeToNode(value, DaemonHttpJsonContext.For<T>())!.AsObject();
        snapshot["streamWatermark"] = JsonSerializer.SerializeToNode(watermark, DaemonHttpJsonContext.Default.StreamWatermarkDto);
        return snapshot.ToJsonString();
    }

    // SECURITY INVARIANT: Summary fields are an allowlist. Never derive a category from an actor or target.
    internal string Audit(AuditQueryResultDto audit) => _full ? Snapshot(audit) :
        Json(new AuditSummary(audit.Entries.Select(entry => new AuditEntrySummary(entry.Sequence,
            entry.OccurredAtUtc, entry.ActionKind, Category(entry.ActionKind), entry.Succeeded)).ToArray(),
            audit.TipSequence, audit.DroppedWithinFloorCount, audit.RootAnchorAvailable, watermark));

    private static string Category(ControlActionKind action) => action switch
    {
        ControlActionKind.AccessTokenIssued or ControlActionKind.AccessTokenRevoked => "AccessToken",
        ControlActionKind.EngineStarted or ControlActionKind.EngineStopped or ControlActionKind.EngineReloaded
            or ControlActionKind.EngineRestarted => "Engine",
        ControlActionKind.ConfigurationApplied or ControlActionKind.ConfigurationRolledBack => "Configuration",
        ControlActionKind.ProxySelected => "ProxyGroup",
        ControlActionKind.RecoveryModeChanged or ControlActionKind.RecoveryCircuitReset => "Recovery",
        ControlActionKind.GuardUnsealed => "Guard",
        ControlActionKind.BaselineApproved => "MachineBaseline",
        ControlActionKind.PostureRegressed => "MachinePosture",
        ControlActionKind.TamperingDriftDetected => "MachineTampering",
        ControlActionKind.BaselineAnchorMismatch => "MachineBaseline",
        ControlActionKind.RecoveryActionRecorded => "Recovery",
        ControlActionKind.PreferencesUpdated => "Preferences",
        _ => "Unknown",
    };

    internal string Transitions(IReadOnlyList<FsmTransitionRecord> transitions) =>
        Json<IReadOnlyList<FsmTransitionRecord>>(_full ? transitions :
            transitions.Select(item => item with { Detail = null }).ToArray());

    internal string Routes(RouteSurveyDto survey)
    {
        if (_full) return Snapshot(survey);
        var routes = survey.Routes;
        // A redacted interface is unknown, never positive evidence that no tunnel exists.
        var namesAvailable = routes.All(route => !string.IsNullOrEmpty(route.InterfaceName));
        return Json(new RouteSummary(survey.ObservedAtUtc,
            namesAvailable || survey.PrimaryInterface is not null ? !string.IsNullOrEmpty(survey.PrimaryInterface) : null,
            routes.Any(route => route.IsDefault && !route.IsIpv6), routes.Any(route => route.IsDefault && route.IsIpv6),
            namesAvailable ? routes.Any(route => route.InterfaceName.StartsWith("utun", StringComparison.Ordinal)) : null,
            survey.RouteCount, survey.Truncated, null, watermark));
    }

    internal string LeakAudit(LeakAuditResultDto result) => Snapshot(_full ? result : result with
    {
        Findings = result.Findings.Select(item => item with { Detail = null }).ToArray(),
    });

    internal string Operation(ConfigOperationStatusDto status) => Snapshot(_full ? status : status with { Detail = null });

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // A compiled hash covers credentials. Only a digest of a canonical snapshot may cross HTTPS.
    internal string Revisions(IReadOnlyList<ConfigRevisionSummaryDto> rows) =>
        Json(rows.Select(row => new RevisionSummary(row.RevisionNumber, row.RequiresRestart, _full ? row.CreatedBy : null,
            row.Summary, row.CreatedAtUtc, row.MaterializedOnRoot, row.IsActive, row.IsPreviousGood)).ToArray());

    internal static string Validation(ConfigValidationResultDto result) =>
        Json(new ValidationResponse(result.Valid, result.RequiresRestart, result.Warnings, result.Errors));

    internal static string ImportPreview(ConfigImportPreviewDto preview) =>
        Json(preview with
        {
            CanonicalSnapshotJson = preview.CanonicalSnapshotJson is { } json ? PublicSnapshot(json) : null,
        });

    internal string Config(NetworkConfigSummaryDto config) => Snapshot(config with
    {
        CanonicalSnapshotJson = _full && config.CanonicalSnapshotJson is { } json ? PublicSnapshot(json) : null,
    });

    internal string Revision(ConfigRevisionDetailDto revision)
    {
        var json = PublicSnapshot(revision.CanonicalSnapshotJson);
        return Snapshot(revision with
        {
            CanonicalSnapshotJson = json,
            CanonicalSnapshotSha256Hex = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json))),
        });
    }

    // The canonical codec validates these three owner collections before returning a snapshot.
    internal static string PublicSnapshot(string json)
    {
        var root = JsonNode.Parse(json)!.AsObject();
        foreach (var fields in Owners(root))
        {
            fields.Remove("secretId", out var secret);
            fields["hasSecret"] = secret is not null;
        }
        return root.ToJsonString();
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // HTTPS never accepts raw secretId values or newSecretPayloads. Every candidate snapshot is parsed
    // unconditionally and bound strictly through owner-scoped secretChanges against the active revision.
    internal static ApplyConfigRequest Candidate(ApplyConfigRequest input)
    {
        if (input.NewSecretPayloads is not null) throw new JsonException();
        var snapshot = ProjectCandidateSnapshot(input.CanonicalSnapshotJson);
        return input with
        {
            CanonicalSnapshotJson = snapshot,
            NewSecretPayloads = null,
            SecretChanges = input.SecretChanges ?? [],
        };
    }

    internal static ValidateConfigRequest Candidate(ValidateConfigRequest input)
    {
        if (input.NewSecretPayloads is not null) throw new JsonException();
        var snapshot = ProjectCandidateSnapshot(input.CanonicalSnapshotJson);
        return input with
        {
            CanonicalSnapshotJson = snapshot,
            NewSecretPayloads = null,
            SecretChanges = input.SecretChanges ?? [],
        };
    }

    internal static RouteTraceRequestDto Candidate(RouteTraceRequestDto input)
    {
        if (input.DraftCanonicalSnapshotJson is not { } draft) return input;
        return input with { DraftCanonicalSnapshotJson = ProjectCandidateSnapshot(draft) };
    }

    private static string ProjectCandidateSnapshot(string canonicalSnapshotJson)
    {
        var options = new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 };
        if (JsonNode.Parse(canonicalSnapshotJson, documentOptions: options) is not JsonObject root)
            throw new JsonException();
        var changed = false;
        foreach (var fields in Owners(root))
        {
            var hasSecretIdKey = fields.TryGetPropertyValue("secretId", out var secretIdNode);
            if (secretIdNode is not null) throw new JsonException();
            if (fields.Remove("hasSecret", out var presence))
            {
                if (presence?.GetValueKind() is not (JsonValueKind.True or JsonValueKind.False) || hasSecretIdKey)
                    throw new JsonException();
                fields["secretId"] = null;
                changed = true;
            }
        }
        return changed ? root.ToJsonString() : canonicalSnapshotJson;
    }

    private static IEnumerable<JsonObject> Owners(JsonObject root)
    {
        foreach (var name in new[] { "exits", "proxyProviders", "ruleProviders" })
        {
            if (root[name] is not JsonArray owners) continue;
            foreach (var owner in owners)
                yield return owner as JsonObject ?? throw new JsonException();
        }
    }
}
