using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Abstractions;

/// <summary>
/// Public read-only summary exposed by the Network module across owner boundaries.
/// </summary>
public sealed record NetworkReadinessSummary(
    TrafficMode TrafficMode,
    GuardMode GuardMode,
    RecoveryMode RecoveryMode,
    bool EngineRunning,
    long ActiveRevision);

public interface INetworkReadinessQuery
{
    ValueTask<Result<NetworkReadinessSummary>> GetSummaryAsync(CancellationToken cancellationToken = default);
}

public sealed record GetNetworkStatusQuery : IQuery<Result<NetworkStatusDto>>;

public sealed record StartEngineCommand(ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.EngineStarted;

    public string Target => "network-engine";

    public string? DescribeAuditDetail(object? outcome, Error? failure) => "start managed engine";
}

public sealed record StopEngineCommand(ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.EngineStopped;

    public string Target => "network-engine";

    public string? DescribeAuditDetail(object? outcome, Error? failure) => "stop managed engine";
}

public sealed record ReloadEngineCommand(ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.EngineReloaded;

    public string Target => "network-engine";

    public string? DescribeAuditDetail(object? outcome, Error? failure) => "reload managed engine configuration";
}

public sealed record RestartEngineCommand(ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.EngineRestarted;

    public string Target => "network-engine";

    public string? DescribeAuditDetail(object? outcome, Error? failure) => "restart managed engine";
}

public sealed record GetNetworkConfigQuery(AccessPermission CallerPermission)
    : IQuery<Result<NetworkConfigSummaryDto>>;

public sealed record ListConfigRevisionsQuery(int Limit = 50)
    : IQuery<Result<IReadOnlyList<ConfigRevisionSummaryDto>>>;

public sealed record ValidateNetworkConfigCommand(
    string CanonicalSnapshotJson,
    IReadOnlyDictionary<Guid, string>? NewSecretPayloads = null,
    IReadOnlyList<SecretChangeDto>? SecretChanges = null)
    : ICommand<Result<ConfigValidationResultDto>>
{
    public override string ToString() => "ValidateNetworkConfigCommand([REDACTED])";
}

public sealed record ApplyNetworkConfigCommand(
    string CanonicalSnapshotJson,
    string Summary,
    ControlActionContext Context,
    IReadOnlyDictionary<Guid, string>? NewSecretPayloads = null,
    long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null,
    IReadOnlyList<SecretChangeDto>? SecretChanges = null)
    : ICommand<Result<ConfigApplyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ConfigurationApplied;

    public string Target => "network-config";

    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        if (failure is null && outcome is ConfigApplyResultDto applied)
        {
            var summary = string.IsNullOrWhiteSpace(Summary) ? "unnamed" : Summary.Trim();
            var restart = applied.RequiresRestart ? "restart required" : "hot reload";
            return FormattableString.Invariant(
                $"summary={summary}, outcome={applied.Outcome}, rev {applied.CandidateRevision} (active {applied.ActiveRevision}), {restart}");
        }

        return ExpectedActiveRevision.HasValue
            ? FormattableString.Invariant($"apply network config (expected rev {ExpectedActiveRevision.Value})")
            : "apply network config";
    }

    public override string ToString() => $"ApplyNetworkConfigCommand(Summary={Summary})";
}

public sealed record BeginApplyNetworkConfigCommand(
    string CanonicalSnapshotJson,
    string Summary,
    ControlActionContext Context,
    IReadOnlyDictionary<Guid, string>? NewSecretPayloads = null,
    long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null,
    IReadOnlyList<SecretChangeDto>? SecretChanges = null)
    : ICommand<Result<ConfigApplyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ConfigurationApplied;

    public string Target => "network-config";

    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        if (failure is null && outcome is ConfigApplyResultDto applied)
        {
            var summary = string.IsNullOrWhiteSpace(Summary) ? "unnamed" : Summary.Trim();
            var restart = applied.RequiresRestart ? "restart required" : "hot reload";
            return FormattableString.Invariant(
                $"summary={summary}, outcome={applied.Outcome}, rev {applied.CandidateRevision} (active {applied.ActiveRevision}), {restart}");
        }

        return ExpectedActiveRevision.HasValue
            ? FormattableString.Invariant($"apply network config (expected rev {ExpectedActiveRevision.Value})")
            : "apply network config";
    }

    public override string ToString() => $"BeginApplyNetworkConfigCommand(Summary={Summary})";
}

public sealed record RollbackNetworkConfigCommand(
    long? TargetRevision,
    ControlActionContext Context,
    long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null)
    : ICommand<Result<ConfigApplyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ConfigurationRolledBack;

    public string Target => TargetRevision.HasValue ? $"network-config:rev-{TargetRevision.Value}" : "network-config:previous-good";

    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        var target = TargetRevision.HasValue
            ? FormattableString.Invariant($"target rev {TargetRevision.Value}")
            : "target previous-good";
        if (failure is null && outcome is ConfigApplyResultDto applied)
        {
            var restart = applied.RequiresRestart ? "restart required" : "hot reload";
            return FormattableString.Invariant(
                $"{target}, outcome={applied.Outcome}, rev {applied.CandidateRevision} (active {applied.ActiveRevision}), {restart}");
        }

        var expected = ExpectedActiveRevision.HasValue
            ? FormattableString.Invariant($"expected rev {ExpectedActiveRevision.Value}")
            : "no expected rev";
        return FormattableString.Invariant($"{target}, {expected}");
    }
}

public sealed record BeginRollbackNetworkConfigCommand(
    long? TargetRevision,
    ControlActionContext Context,
    long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null)
    : ICommand<Result<ConfigApplyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ConfigurationRolledBack;

    public string Target => TargetRevision.HasValue ? $"network-config:rev-{TargetRevision.Value}" : "network-config:previous-good";

    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        var target = TargetRevision.HasValue
            ? FormattableString.Invariant($"target rev {TargetRevision.Value}")
            : "target previous-good";
        if (failure is null && outcome is ConfigApplyResultDto applied)
        {
            var restart = applied.RequiresRestart ? "restart required" : "hot reload";
            return FormattableString.Invariant(
                $"{target}, outcome={applied.Outcome}, rev {applied.CandidateRevision} (active {applied.ActiveRevision}), {restart}");
        }

        var expected = ExpectedActiveRevision.HasValue
            ? FormattableString.Invariant($"expected rev {ExpectedActiveRevision.Value}")
            : "no expected rev";
        return FormattableString.Invariant($"{target}, {expected}");
    }
}

public sealed record GetConfigRevisionDetailQuery(long RevisionNumber)
    : IQuery<Result<ConfigRevisionDetailDto>>;

public sealed record GetConfigOperationQuery(Guid OperationId)
    : IQuery<Result<ConfigOperationStatusDto>>;

public sealed record GetConfigOperationByKeyQuery(string CallerIdentifier, string ClientRequestKey)
    : IQuery<Result<ConfigOperationStatusDto>>;

public sealed record GetRoutingMapQuery(
    AccessPermission CallerPermission,
    string? Cursor = null,
    int Limit = 200)
    : IQuery<Result<RoutingMapSnapshotDto>>;

public sealed record TraceRouteCommand(RouteTraceRequestDto Request)
    : ICommand<Result<RouteTraceResultDto>>
{
    public override string ToString() => "TraceRouteCommand([REDACTED])";
}

public sealed record SelectProxyDetailedCommand(
    string GroupName,
    string ProxyName,
    ControlActionContext Context)
    : ICommand<Result<SelectProxyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ProxySelected;

    public string Target => $"proxy-group:{GroupName}";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null && outcome is SelectProxyResultDto selected
            ? FormattableString.Invariant($"proxy={selected.SelectedProxy}, source={selected.SelectionSource}, version={selected.SelectionVersion}")
            : "select proxy";
}

public sealed record GetGlobalRoutingQuery : IQuery<Result<GlobalRoutingStateDto>>;

public sealed record SelectGlobalTargetCommand(
    string SelectedTarget,
    ControlActionContext Context)
    : ICommand<Result<SelectGlobalTargetResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ProxySelected;

    public string Target => "global-routing";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null && outcome is SelectGlobalTargetResultDto selected
            ? FormattableString.Invariant($"target={selected.SelectedTarget}, source={selected.SelectionSource}, version={selected.SelectionVersion}")
            : "select global target";
}

public sealed record ExportRedactedConfigQuery : IQuery<Result<string>>;

public sealed record ImportNetworkConfigCommand(string RawEngineConfigPayload)
    : ICommand<Result<ConfigImportPreviewDto>>
{
    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() => "ImportNetworkConfigCommand([REDACTED])";
}

public sealed record ImportAndApplyNetworkConfigCommand(
    string RawEngineConfigPayload,
    string Summary,
    ControlActionContext Context,
    long? ExpectedActiveRevision = null,
    string? ClientRequestKey = null)
    : ICommand<Result<ConfigApplyResultDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ConfigurationApplied;

    public string Target => "network-config";

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Never include RawEngineConfigPayload in audit detail.
    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        if (failure is null && outcome is ConfigApplyResultDto applied)
        {
            var summary = string.IsNullOrWhiteSpace(Summary) ? "unnamed" : Summary.Trim();
            var restart = applied.RequiresRestart ? "restart required" : "hot reload";
            return FormattableString.Invariant(
                $"import summary={summary}, outcome={applied.Outcome}, rev {applied.CandidateRevision} (active {applied.ActiveRevision}), {restart}");
        }

        return ExpectedActiveRevision.HasValue
            ? FormattableString.Invariant($"import network config (expected rev {ExpectedActiveRevision.Value})")
            : "import network config";
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    public override string ToString() => $"ImportAndApplyNetworkConfigCommand(Summary={Summary})";
}

public sealed record GetGeodataStatusQuery : IQuery<Result<GeodataStatusDto>>;

public sealed record FetchGeodataCommand(
    GeodataKind Kind,
    Uri SourceUri,
    string ExpectedSha256Hex,
    string? PinnedVersion,
    ControlActionContext Context)
    : ICommand<Result<MaterializedAssetDto>>;

public sealed record ImportGeodataCommand(
    GeodataKind Kind,
    string LocalSourcePath,
    string ExpectedSha256Hex,
    ControlActionContext Context)
    : ICommand<Result<MaterializedAssetDto>>;

public sealed record GetProvidersStatusQuery : IQuery<Result<ProvidersStatusDto>>;

public sealed record SyncProviderCommand(
    MaterializedAssetKind Kind,
    string ProviderName,
    Uri SourceUri,
    string ExpectedSha256Hex,
    ControlActionContext Context)
    : ICommand<Result<MaterializedAssetDto>>;

public sealed record ListProxyGroupsQuery : IQuery<Result<IReadOnlyList<ProxyGroupSummaryDto>>>;

public sealed record SelectProxyCommand(
    string GroupName,
    string ProxyName,
    ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.ProxySelected;

    public string Target => $"proxy-group:{GroupName}";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null
            ? FormattableString.Invariant($"proxy={ProxyName}")
            : "select proxy";
}

public sealed record TestExitDelayCommand(
    string ExitName,
    string TestUrl,
    int TimeoutMilliseconds = 5000)
    : ICommand<Result<int>>;

public sealed record GetRecoveryStatusQuery : IQuery<Result<RecoveryStatusDto>>;

public sealed record SetRecoveryModeCommand(
    RecoveryMode Mode,
    ControlActionContext Context)
    : ICommand<Result<RecoveryStatusDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.RecoveryModeChanged;

    public string Target => $"recovery-mode:{Mode}";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null && outcome is RecoveryStatusDto status
            ? FormattableString.Invariant($"mode={status.Mode}, phase={status.Phase}, health={status.HealthPhase}")
            : FormattableString.Invariant($"mode={Mode}");
}

public sealed record ResetRecoveryCircuitCommand(ControlActionContext Context)
    : ICommand<Result<RecoveryStatusDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.RecoveryCircuitReset;

    public string Target => "recovery-circuit";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null && outcome is RecoveryStatusDto status
            ? FormattableString.Invariant($"circuit reset, mode={status.Mode}, phase={status.Phase}")
            : "reset recovery circuit breaker";
}

public sealed record GetGuardStatusQuery : IQuery<Result<GuardStatusDto>>;

public sealed record UnsealGuardCommand(ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.GuardUnsealed;

    public string Target => "network-guard";

    public string? DescribeAuditDetail(object? outcome, Error? failure) => "unseal network guard";
}

public sealed record GetRoutesQuery(AccessPermission CallerPermission)
    : IQuery<Result<RouteSurveyDto>>;

public sealed record RunLeakAuditCommand(AccessPermission CallerPermission)
    : ICommand<Result<LeakAuditResultDto>>;

public sealed record ReconcileNetworkStartupCommand : ICommand<UnitResult>;
