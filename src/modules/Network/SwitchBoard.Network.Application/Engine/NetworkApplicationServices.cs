using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Application.Routing;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>Composition forwards these two methods to the corresponding typed bus builder overloads.</summary>
public interface INetworkHandlerRegistry
{
    void Register<TRequest, TValue>(Func<TRequest, CancellationToken, ValueTask<Result<TValue>>> handler)
        where TRequest : IRequest<Result<TValue>>;

    void Register<TRequest>(Func<TRequest, CancellationToken, ValueTask<UnitResult>> handler)
        where TRequest : IRequest<UnitResult>;
}

public sealed record NetworkApplicationServices(
    NetworkConfigHandlers Configuration,
    AssetHandlers Assets,
    EngineHandlers Engine,
    RoutingHandlers Routing,
    ConnectivityHandlers Connectivity)
{
    public void RegisterHandlers(INetworkHandlerRegistry builder)
    {
        builder.Register<GetNetworkConfigQuery, NetworkConfigSummaryDto>(Configuration.GetConfigAsync);
        builder.Register<ListConfigRevisionsQuery, IReadOnlyList<ConfigRevisionSummaryDto>>(Configuration.ListRevisionsAsync);
        builder.Register<GetConfigRevisionDetailQuery, ConfigRevisionDetailDto>(Configuration.GetConfigRevisionDetailAsync);
        builder.Register<GetConfigOperationQuery, ConfigOperationStatusDto>(Configuration.GetConfigOperationAsync);
        builder.Register<GetConfigOperationByKeyQuery, ConfigOperationStatusDto>(Configuration.GetConfigOperationByKeyAsync);
        builder.Register<ValidateNetworkConfigCommand, ConfigValidationResultDto>(Configuration.ValidateConfigAsync);
        builder.Register<ApplyNetworkConfigCommand, ConfigApplyResultDto>(Configuration.ApplyConfigAsync);
        builder.Register<BeginApplyNetworkConfigCommand, ConfigApplyResultDto>(Configuration.BeginApplyConfigAsync);
        builder.Register<RollbackNetworkConfigCommand, ConfigApplyResultDto>(Configuration.RollbackConfigAsync);
        builder.Register<BeginRollbackNetworkConfigCommand, ConfigApplyResultDto>(Configuration.BeginRollbackConfigAsync);
        builder.Register<ExportRedactedConfigQuery, string>(Configuration.ExportRedactedAsync);
        builder.Register<ImportNetworkConfigCommand, ConfigImportPreviewDto>(Configuration.ImportConfigAsync);
        builder.Register<ImportAndApplyNetworkConfigCommand, ConfigApplyResultDto>(Configuration.ImportAndApplyConfigAsync);
        builder.Register<ReconcileNetworkStartupCommand>(Configuration.ReconcileStartupAsync);
        builder.Register<GetGeodataStatusQuery, GeodataStatusDto>(Assets.GetGeodataStatusAsync);
        builder.Register<GetProvidersStatusQuery, ProvidersStatusDto>(Assets.GetProvidersStatusAsync);
        builder.Register<FetchGeodataCommand, MaterializedAssetDto>(Assets.FetchGeodataAsync);
        builder.Register<ImportGeodataCommand, MaterializedAssetDto>(Assets.ImportGeodataAsync);
        builder.Register<SyncProviderCommand, MaterializedAssetDto>(Assets.SyncProviderAsync);
        builder.Register<GetNetworkStatusQuery, NetworkStatusDto>(Engine.GetStatusAsync);
        builder.Register<StartEngineCommand>(Engine.StartAsync);
        builder.Register<StopEngineCommand>(Engine.StopAsync);
        builder.Register<ReloadEngineCommand>(Engine.ReloadAsync);
        builder.Register<RestartEngineCommand>(Engine.RestartAsync);
        builder.Register<GetGuardStatusQuery, GuardStatusDto>(Engine.GetGuardStatusAsync);
        builder.Register<UnsealGuardCommand>(Engine.UnsealGuardAsync);
        builder.Register<ListProxyGroupsQuery, IReadOnlyList<ProxyGroupSummaryDto>>(Routing.ListProxyGroupsAsync);
        builder.Register<GetRoutingMapQuery, RoutingMapSnapshotDto>(Routing.GetRoutingMapAsync);
        builder.Register<TraceRouteCommand, RouteTraceResultDto>(Routing.TraceRouteAsync);
        builder.Register<SelectProxyDetailedCommand, SelectProxyResultDto>(Routing.SelectProxyDetailedAsync);
        builder.Register<SelectProxyCommand>(Routing.SelectProxyAsync);
        builder.Register<GetGlobalRoutingQuery, GlobalRoutingStateDto>(Routing.GetGlobalRoutingAsync);
        builder.Register<SelectGlobalTargetCommand, SelectGlobalTargetResultDto>(Routing.SelectGlobalTargetAsync);
        builder.Register<TestExitDelayCommand, int>(Routing.TestExitDelayAsync);
        builder.Register<GetRecoveryStatusQuery, RecoveryStatusDto>(Connectivity.GetRecoveryStatusAsync);
        builder.Register<SetRecoveryModeCommand, RecoveryStatusDto>(Connectivity.SetRecoveryModeAsync);
        builder.Register<ResetRecoveryCircuitCommand, RecoveryStatusDto>(Connectivity.ResetRecoveryCircuitAsync);
        builder.Register<GetRoutesQuery, RouteSurveyDto>(Connectivity.GetRoutesAsync);
        builder.Register<RunLeakAuditCommand, LeakAuditResultDto>(Connectivity.RunLeakAuditAsync);
    }
}
