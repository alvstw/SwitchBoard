using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Connectivity;

public sealed class ConnectivityHandlers(
    NetworkMonitorHost monitor,
    INetworkConfigStore store,
    IRootSupervisorGateway supervisor,
    IPrimaryInterfaceObserver interfaces,
    TimeProvider clock)
{
    public ValueTask<Result<RecoveryStatusDto>> GetRecoveryStatusAsync(
        GetRecoveryStatusQuery query, CancellationToken cancellationToken = default) =>
        monitor.GetSnapshotAsync(cancellationToken);

    public ValueTask<Result<RecoveryStatusDto>> SetRecoveryModeAsync(
        SetRecoveryModeCommand command, CancellationToken cancellationToken = default) =>
        monitor.ChangePolicyAsync(command.Mode, command.Context.Actor.Identifier, cancellationToken);

    public ValueTask<Result<RecoveryStatusDto>> ResetRecoveryCircuitAsync(
        ResetRecoveryCircuitCommand command, CancellationToken cancellationToken = default) =>
        monitor.ChangePolicyAsync(null, command.Context.Actor.Identifier, cancellationToken);

    public async ValueTask<Result<RouteSurveyDto>> GetRoutesAsync(
        GetRoutesQuery query, CancellationToken cancellationToken = default)
    {
        var survey = await monitor.PollRoutesOnceAsync(cancellationToken);
        if (survey.IsFailure) return survey.Error;
        var snapshot = survey.Value;
        var disclose = query.CallerPermission == AccessPermission.Administer;
        return new RouteSurveyDto(snapshot.ObservedAtUtc, disclose ? snapshot.PrimaryInterface : null,
            snapshot.Routes.Count, snapshot.Truncated, disclose ? snapshot.Routes :
                snapshot.Routes.Select(r => r with { Gateway = string.Empty, InterfaceName = string.Empty }).ToArray());
    }

    // SECURITY INVARIANT: Evidence is limited to local observations and supervisor status.
    // A physical default route alone cannot prove a bypass when more specific routes win.
    public async ValueTask<Result<LeakAuditResultDto>> RunLeakAuditAsync(
        RunLeakAuditCommand command, CancellationToken cancellationToken = default)
    {
        var active = await store.LoadActiveAsync(cancellationToken);
        var survey = await monitor.PollRoutesOnceAsync(cancellationToken);
        var status = await supervisor.GetStatusAsync(cancellationToken);
        var link = await interfaces.ObservePrimaryInterfaceAsync(cancellationToken);
        var missing = new List<string>();
        var findings = new List<LeakAuditFindingDto>();
        var disclose = command.CallerPermission == AccessPermission.Administer;
        if (active.IsFailure || active.Value is null) missing.Add("ActiveConfiguration");
        if (survey.IsFailure || survey.Value.Routes.Count == 0) missing.Add("Routes");
        else if (survey.Value.Truncated) missing.Add("CompleteRouteTable");
        if (status.IsFailure) missing.Add("SupervisorStatus");
        else if (status.Value.InFlightRevision.HasValue) missing.Add("SettledRevision");
        if (link.IsFailure || string.IsNullOrWhiteSpace(link.Value.PrimaryInterfaceName)) missing.Add("PrimaryInterface");
        else if (!link.Value.LinkUp) missing.Add("ActiveLink");

        if (active.IsSuccess && active.Value is { } config)
        {
            if (status.IsSuccess && status.Value.EnginePhase != EnginePhase.Running)
                findings.Add(new("EngineNotRunning", "Critical", "The engine is not running."));
            if (config.Traffic.Mode == TrafficMode.SystemProxy)
            {
                missing.Add("EffectiveSystemProxySettings");
            }
            else
            {
                var guarded = config.Traffic.GuardMode == GuardMode.GuardTunnel;
                if (guarded && status.IsSuccess && status.Value.GuardPhase != GuardPhase.GuardTunnelActive)
                    findings.Add(new("GuardInactive", "Critical", "The configured guard is not active."));
                if (guarded && config.DeriveSessionDnsTarget() is { } expected)
                {
                    if (link.IsFailure || link.Value.ActiveDnsServers.Count == 0 ||
                        !link.Value.ActiveDnsServers.Contains(expected, StringComparer.Ordinal))
                        missing.Add("SessionDnsTarget");
                }
                if (survey.IsSuccess && survey.Value.Routes.Count > 0 && (guarded || config.Tunnel.AutoRoute))
                {
                    var observed = survey.Value.Routes.Where(r => !r.IsDefault && r.Flags.Contains('U')
                        && !r.Flags.Contains('I') && !r.Flags.Contains('R') && !r.Flags.Contains('B')).ToLookup(r => r.Destination, StringComparer.Ordinal);
                    var primary = link.IsSuccess ? link.Value.PrimaryInterfaceName : survey.Value.PrimaryInterface;
                    var required = config.EffectiveEngineTunnelRoutes();
                    var absent = 0;
                    var bypass = 0;
                    foreach (var prefix in required)
                    {
                        if (!observed.Contains(prefix.Value)) absent++;
                        else if (observed[prefix.Value].Any(r => r.InterfaceName == primary)) bypass++;
                    }
                    if (absent > 0) missing.Add("EffectiveTunnelRouteCoverage");
                    if (bypass > 0)
                        findings.Add(new("TunnelRouteOnPrimary", "Critical",
                            "A requested tunnel route was observed on the primary interface.",
                            disclose ? $"{bypass} route(s) on {primary}." : null));
                    if (guarded && config.EffectiveGuardTunnelRoutes().Any(p => !observed.Contains(p.Value)))
                        missing.Add("GuardRouteCoverage");
                }
                else if (!guarded && !config.Tunnel.AutoRoute) missing.Add("EffectiveTunnelRouteCoverage");
            }
        }

        return new LeakAuditResultDto(clock.GetUtcNow(), missing.Count == 0 && findings.Count == 0, missing, findings);
    }
}
