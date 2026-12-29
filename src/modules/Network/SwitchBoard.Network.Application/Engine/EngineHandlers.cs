using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Engine;

public sealed class EngineHandlers(
    NetworkConfigHandlers configuration,
    IRootSupervisorGateway supervisor,
    NetworkMonitorHost monitor,
    IEventStreamHub events,
    TimeProvider clock) : INetworkReadinessQuery
{
    public async ValueTask<Result<NetworkStatusDto>> GetStatusAsync(
        GetNetworkStatusQuery query, CancellationToken cancellationToken = default)
    {
        var config = await configuration.GetConfigAsync(new(AccessPermission.Observe), cancellationToken);
        if (config.IsFailure) return config.Error;
        var snapshot = await monitor.GetSnapshotAsync(cancellationToken);
        if (snapshot.IsFailure) return snapshot.Error;
        var result = await supervisor.GetStatusAsync(cancellationToken);
        if (result.IsFailure && result.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout))
            return result.Error;
        var status = result.IsSuccess ? result.Value : null;
        string? version = null;
        if (status?.EnginePhase == EnginePhase.Running)
        {
            var read = await supervisor.GetVersionAsync(cancellationToken);
            if (read.IsSuccess) version = read.Value;
        }

        return new NetworkStatusDto(status?.EnginePhase.ToString() ?? "Unavailable",
            status?.RevisionPhase.ToString() ?? "Unavailable", status?.GuardPhase.ToString() ?? "Unavailable",
            status?.ActiveRevision ?? config.Value.ActiveRevision ?? 0,
            status?.PreviousGoodRevision ?? config.Value.PreviousGoodRevision ?? 0,
            status?.Pid, status?.DroppedPacketCount ?? 0, status?.EngineGeneration ?? 0,
            status?.FaultKind.ToString() ?? "Unknown", snapshot.Value.HealthPhase, snapshot.Value.Mode,
            snapshot.Value.Phase, snapshot.Value.CircuitTripped, config.Value.TrafficMode, config.Value.GuardMode,
            status is not null, version);
    }

    public async ValueTask<Result<NetworkReadinessSummary>> GetSummaryAsync(CancellationToken cancellationToken = default)
    {
        var result = await GetStatusAsync(new(), cancellationToken);
        if (result.IsFailure) return result.Error;
        var status = result.Value;
        return new NetworkReadinessSummary(status.TrafficMode ?? TrafficMode.Tun, status.GuardMode ?? GuardMode.GuardTunnel,
            status.RecoveryMode, status.SupervisorReachable && status.EnginePhase == nameof(EnginePhase.Running),
            status.ActiveRevision);
    }

    public async ValueTask<Result<GuardStatusDto>> GetGuardStatusAsync(
        GetGuardStatusQuery query, CancellationToken cancellationToken = default)
    {
        var config = await configuration.GetConfigAsync(new(AccessPermission.Observe), cancellationToken);
        if (config.IsFailure) return config.Error;
        var read = await supervisor.GetStatusAsync(cancellationToken);
        if (read.IsFailure && read.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout)) return read.Error;
        var status = read.IsSuccess ? read.Value : null;
        var defaults = TrafficSettings.CreateDefault();
        return new GuardStatusDto(config.Value.GuardMode ?? defaults.GuardMode,
            config.Value.GuardFaultPolicy ?? defaults.GuardFaultPolicy,
            config.Value.FaultReleaseTimeoutSeconds ?? (int)defaults.GuardFaultReleaseTimeout.TotalSeconds,
            config.Value.BlockIpv6WhenEngineIpv6Disabled ?? defaults.BlockIpv6WhenEngineIpv6Disabled,
            status?.GuardPhase.ToString() ?? "Unavailable", status?.DroppedPacketCount ?? 0, status is not null);
    }

    public ValueTask<UnitResult> StartAsync(StartEngineCommand command, CancellationToken cancellationToken = default) =>
        LifecycleAsync(supervisor.StartEngineAsync, "Engine started.", cancellationToken, requireActiveConfig: true, action: "starting");

    public ValueTask<UnitResult> StopAsync(StopEngineCommand command, CancellationToken cancellationToken = default) =>
        LifecycleAsync(supervisor.StopEngineAsync, "Engine stopped.", cancellationToken);

    public ValueTask<UnitResult> ReloadAsync(ReloadEngineCommand command, CancellationToken cancellationToken = default) =>
        LifecycleAsync(supervisor.ReloadEngineAsync, "Engine reloaded.", cancellationToken, requireActiveConfig: true, action: "reloading");

    public ValueTask<UnitResult> RestartAsync(RestartEngineCommand command, CancellationToken cancellationToken = default) =>
        LifecycleAsync(supervisor.RestartEngineAsync, "Engine restarted.", cancellationToken, requireActiveConfig: true, action: "restarting");

    public ValueTask<UnitResult> UnsealGuardAsync(UnsealGuardCommand command, CancellationToken cancellationToken = default) =>
        LifecycleAsync(supervisor.UnsealIdempotentlyAsync, "Guard unsealed.", cancellationToken);

    private async ValueTask<UnitResult> LifecycleAsync(
        Func<CancellationToken, ValueTask<UnitResult>> execute, string summary, CancellationToken ct,
        bool requireActiveConfig = false, string action = "operating")
    {
        var result = await monitor.PlannedAsync<bool>(false, async token =>
        {
            if (requireActiveConfig)
            {
                var config = await configuration.GetConfigAsync(new(AccessPermission.Observe), token);
                if (config.IsFailure) return config.Error;
                if (config.Value.ActiveRevision is not > 0)
                    return new ConflictError($"No active configuration. Import and apply a configuration before {action} the engine.");
            }

            var response = await execute(token);
            if (response.IsFailure) return response.Error;
            events.Publish(new("network.engine", AccessPermission.Observe, clock.GetUtcNow(), summary));
            return true;
        }, ct);
        return result.IsFailure ? result.Error : UnitResult.Success();
    }
}
