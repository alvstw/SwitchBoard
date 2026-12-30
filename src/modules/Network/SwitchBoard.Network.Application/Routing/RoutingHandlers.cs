using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Configuration;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Routing;

public sealed partial class RoutingHandlers(
    INetworkConfigStore store,
    IRootSupervisorGateway supervisor,
    NetworkMonitorHost monitor,
    IEventStreamHub events,
    TimeProvider clock,
    IOutboundHostValidator? hostValidator = null)
{
    private readonly SemaphoreSlim _selectionGate = new(1, 1);
    private long _selectionVersion;
    private string? _lastObservation;

    public async ValueTask<Result<IReadOnlyList<ProxyGroupSummaryDto>>> ListProxyGroupsAsync(
        ListProxyGroupsQuery query, CancellationToken cancellationToken = default)
    {
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        if (active.Value is null) return Array.Empty<ProxyGroupSummaryDto>();
        var live = await supervisor.ListProxyGroupsDetailedAsync(cancellationToken);
        if (live.IsFailure && live.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout)) return live.Error;
        var graph = RoutingGraph.Create(active.Value, live.IsSuccess ? live.Value : null);
        return graph.IsFailure ? graph.Error : graph.Value.Summaries();
    }

    public async ValueTask<UnitResult> SelectProxyAsync(SelectProxyCommand command, CancellationToken cancellationToken = default)
    {
        var result = await SelectProxyDetailedAsync(new(command.GroupName, command.ProxyName, command.Context), cancellationToken);
        return result.IsFailure ? result.Error : UnitResult.Success();
    }

    public async ValueTask<Result<SelectProxyResultDto>> SelectProxyDetailedAsync(
        SelectProxyDetailedCommand command, CancellationToken cancellationToken = default)
    {
        await _selectionGate.WaitAsync(cancellationToken);
        try
        {
            // The monitor holds its mutation gate through readback and records the override even
            // when an acknowledged selection cannot subsequently be confirmed.
            Result<SelectProxyResultDto> observation = new UnavailableError("Selection was not observed.");
            var result = await monitor.ManualSelectionAsync(async ct =>
            {
                var change = await SelectAsync(command, ct);
                if (change.IsFailure) return change;
                _lastObservation = null;
                var version = ++_selectionVersion;
                var read = await supervisor.ListProxyGroupsDetailedAsync(CancellationToken.None);
                var now = clock.GetUtcNow();
                events.Publish(new("network.routing.changed", AccessPermission.Observe, now, "Proxy selection changed."));
                if (read.IsFailure) observation = read.Error;
                else if (!read.Value.Selected.TryGetValue(command.GroupName, out var selected) || selected != command.ProxyName
                    || !read.Value.Groups.TryGetValue(command.GroupName, out var members)
                    || members.Count > 1024 || !members.Contains(selected, StringComparer.Ordinal))
                    observation = new ConflictError("The requested selection was not confirmed.");
                else
                    observation = new SelectProxyResultDto(command.GroupName, selected, RoutingSelectionSource.Observed,
                        version, now, now + RecoveryFsm.ManualOverridePause);
                return UnitResult.Success();
            }, cancellationToken);
            return result.IsFailure ? result.Error : observation;
        }
        finally { _selectionGate.Release(); }
    }

    private async ValueTask<UnitResult> SelectAsync(SelectProxyDetailedCommand command, CancellationToken ct)
    {
        if (!GroupName.Create(command.GroupName).TryGetValue(out var name) || !ValidName(command.GroupName)
            || !ProxyName.Create(command.ProxyName).TryGetValue(out var proxy) || !ValidName(command.ProxyName))
            return new InvalidValueError("Invalid group or proxy name.");
        var active = await store.LoadActiveAsync(ct);
        if (active.IsFailure) return active.Error;
        var group = active.Value?.ProxyGroups.FirstOrDefault(g => g.Name == name);
        if (group is null) return new NotFoundError("Proxy group is absent from the active configuration.");
        if (group.Kind != ProxyGroupKind.Select) return new ProxyGroupNotSelectableError(name, group.Kind);
        if (!group.Proxies.Contains(proxy))
        {
            if (group.UseProviders.Count == 0) return new ProxyNotInGroupError(name, proxy);
            var live = await supervisor.ListProxyGroupsDetailedAsync(ct);
            if (live.IsFailure) return live.Error;
            if (!live.Value.Groups.TryGetValue(name.Value, out var members) || members.Count > 1024
                || !members.Contains(proxy.Value, StringComparer.Ordinal))
                return new ProxyNotInGroupError(name, proxy);
        }
        return await supervisor.SelectProxyAsync(name.Value, proxy.Value, ct);
    }

    public async ValueTask<Result<GlobalRoutingStateDto>> GetGlobalRoutingAsync(
        GetGlobalRoutingQuery query, CancellationToken cancellationToken = default)
    {
        var state = await store.GetRevisionStateAsync(cancellationToken);
        if (state.IsFailure) return state.Error;
        if (state.Value.ActiveRevisionNumber is not { } revision)
            return new NotFoundError("No active configuration.");
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        if (active.Value is not { } config) return new NotFoundError("No active configuration.");

        LiveProxyGroupsSnapshot? live = null;
        DateTimeOffset? observed = null;
        if (config.Basic.Mode == RoutingMode.Global)
        {
            var fenced = await ReadFencedLiveGroupsAsync(revision, cancellationToken);
            if (fenced.IsFailure) return fenced.Error;
            live = fenced.Value.Live;
            observed = fenced.Value.ObservedAtUtc;
        }

        var current = await store.GetRevisionStateAsync(cancellationToken);
        if (current.IsFailure) return current.Error;
        if (current.Value != state.Value) return new ConflictError("Revision changed during Global routing read.");

        var graph = RoutingGraph.Create(config, live);
        return graph.IsFailure ? graph.Error : graph.Value.BuildGlobalState(config, observed);
    }

    private async ValueTask<Result<(LiveProxyGroupsSnapshot? Live, DateTimeOffset? ObservedAtUtc, long Generation)>> ReadFencedLiveGroupsAsync(
        long revision, CancellationToken ct)
    {
        var before = await supervisor.GetStatusAsync(ct);
        if (before.IsFailure && before.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout))
            return before.Error;
        var status = before.IsSuccess ? before.Value : null;
        var generation = status?.EngineGeneration ?? 0;
        LiveProxyGroupsSnapshot? live = null;
        DateTimeOffset? observed = null;
        if (status is { EnginePhase: EnginePhase.Running, InFlightRevision: null } && status.ActiveRevision == revision)
        {
            var read = await supervisor.ListProxyGroupsDetailedAsync(ct);
            if (read.IsFailure && read.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout))
                return read.Error;
            if (read.IsSuccess)
            {
                live = read.Value;
                observed = clock.GetUtcNow();
            }

            // SECURITY INVARIANT: Never join observations from a different engine or revision.
            var after = await supervisor.GetStatusAsync(ct);
            if (after.IsFailure) return after.Error;
            if (after.Value.EngineGeneration != generation || after.Value.ActiveRevision != revision
                || after.Value.InFlightRevision.HasValue || after.Value.EnginePhase != EnginePhase.Running
                || after.Value.OperationId != status.OperationId)
                return new ConflictError("Engine changed during Global routing read.");
        }

        return (live, observed, generation);
    }

    public async ValueTask<Result<SelectGlobalTargetResultDto>> SelectGlobalTargetAsync(
        SelectGlobalTargetCommand command, CancellationToken cancellationToken = default)
    {
        await _selectionGate.WaitAsync(cancellationToken);
        try
        {
            Result<SelectGlobalTargetResultDto> observation = new UnavailableError("Global routing selection was not observed.");
            var result = await monitor.ManualSelectionAsync(async ct =>
            {
                if (!ProxyName.Create(command.SelectedTarget).TryGetValue(out var target) || !ValidName(command.SelectedTarget))
                    return new InvalidValueError("Invalid global routing target name.");
                var active = await store.LoadActiveAsync(ct);
                if (active.IsFailure) return active.Error;
                if (active.Value is not { } config) return new NotFoundError("No active configuration.");
                if (config.Basic.Mode != RoutingMode.Global)
                    return new GlobalRoutingInactiveError(config.Basic.Mode);
                if (target.IsReservedBuiltInName)
                    return new GlobalTargetNotAllowedError(target.Value);
                var allowed = config.ProxyGroups.Any(g => string.Equals(g.Name.Value, target.Value, StringComparison.Ordinal))
                    || config.Exits.Any(e => string.Equals(e.Name.Value, target.Value, StringComparison.Ordinal));
                if (!allowed)
                    return new GlobalTargetNotFoundError(target);

                var change = await supervisor.SelectProxyAsync(RoutingGraph.GlobalSelectorName, target.Value, ct);
                if (change.IsFailure) return change;
                _lastObservation = null;
                var version = ++_selectionVersion;
                var read = await supervisor.ListProxyGroupsDetailedAsync(CancellationToken.None);
                var now = clock.GetUtcNow();
                events.Publish(new("network.routing.changed", AccessPermission.Observe, now, "Global routing target changed."));
                if (read.IsFailure) observation = read.Error;
                else if (!read.Value.Selected.TryGetValue(RoutingGraph.GlobalSelectorName, out var selected) || selected != target.Value
                    || !read.Value.Groups.TryGetValue(RoutingGraph.GlobalSelectorName, out var members)
                    || members.Count > 1024 || !members.Contains(selected, StringComparer.Ordinal))
                    observation = new ConflictError("The requested Global routing selection was not confirmed.");
                else
                {
                    var graph = RoutingGraph.Create(config, read.Value);
                    if (graph.IsFailure) observation = graph.Error;
                    else
                    {
                        var route = graph.Value.Resolve(selected);
                        observation = new SelectGlobalTargetResultDto(
                            selected,
                            RoutingSelectionSource.Observed,
                            route.Destination,
                            route.Status,
                            route.Chain,
                            version,
                            now,
                            now + RecoveryFsm.ManualOverridePause);
                    }
                }
                return UnitResult.Success();
            }, cancellationToken);
            return result.IsFailure ? result.Error : observation;
        }
        finally { _selectionGate.Release(); }
    }

    public async ValueTask<Result<RouteTraceResultDto>> TraceRouteAsync(
        TraceRouteCommand command, CancellationToken cancellationToken = default)
    {
        var request = command.Request;
        if (request is null) return new InvalidValueError("Route trace request is required.");
        if (request is { BaseRevision: null, DraftCanonicalSnapshotJson: { } standalone })
            return ParseTraceDraft(standalone).Bind(config => RouteTracer.Trace(config, request, null));
        var state = await store.GetRevisionStateAsync(cancellationToken);
        if (state.IsFailure) return state.Error;
        var revision = state.Value.ActiveRevisionNumber;
        if (request.BaseRevision is { } expected && expected != (revision ?? 0))
            return new ConflictError($"Base revision changed. currentActiveRevision={revision ?? 0}.");
        if (request.DraftCanonicalSnapshotJson is { } draft)
        {
            var parsed = ParseTraceDraft(draft);
            return parsed.IsFailure ? parsed.Error : RouteTracer.Trace(parsed.Value, request, revision);
        }

        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        if (active.Value is null) return new NotFoundError("No active configuration.");
        LiveProxyGroupsSnapshot? live = null;
        long engineGeneration = 0;
        if (active.Value.Basic.Mode == RoutingMode.Global && revision is { } activeRevision)
        {
            var fenced = await ReadFencedLiveGroupsAsync(activeRevision, cancellationToken);
            if (fenced.IsFailure && fenced.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout))
                return fenced.Error;
            if (fenced.IsSuccess)
            {
                live = fenced.Value.Live;
                engineGeneration = fenced.Value.Generation;
            }
        }
        var current = await store.GetRevisionStateAsync(cancellationToken);
        if (current.IsFailure) return current.Error;
        if (current.Value != state.Value) return new ConflictError("Revision changed during route tracing.");
        return RouteTracer.Trace(active.Value, request, revision, live, engineGeneration);
    }

    public async ValueTask<Result<int>> TestExitDelayAsync(
        TestExitDelayCommand command, CancellationToken cancellationToken = default)
    {
        if (!ValidName(command.ExitName) || !ProxyName.Create(command.ExitName).TryGetValue(out var exit) || exit.IsBuiltIn
            || !SafeHttpUrl.Create(command.TestUrl).TryGetValue(out var url)
            || !Uri.TryCreate(url.Value, UriKind.Absolute, out var parsed)
            || !OutboundUrlPolicy.IsAllowed(parsed)
            || command.TimeoutMilliseconds is < 500 or > 10000)
            return new InvalidValueError("Expected one exit, a public HTTPS URL and a timeout of 500..10000 ms.");
        if (hostValidator is not null)
        {
            var hostCheck = await hostValidator.ValidatePublicHostAsync(parsed, cancellationToken);
            if (hostCheck.IsFailure) return hostCheck.Error;
        }
        return await supervisor.TestSingleExitDelayAsync(exit.Value, url.Value,
            TimeSpan.FromMilliseconds(command.TimeoutMilliseconds), cancellationToken);
    }

    private Result<NetworkConfiguration> ParseTraceDraft(string json) =>
        CanonicalConfigJsonCodec.Deserialize(json, snapshot =>
        {
            // Draft route tracing never resolves credentials or persists state; bind remote providers
            // without a secret slot to ephemeral placeholders so public snapshots trace accurately.
            for (var i = 0; i < snapshot.ProxyProviders.Length; i++)
            {
                if (snapshot.ProxyProviders[i] is { SourceKind: ProviderSourceKind.Remote, SecretId: null } provider)
                    snapshot.ProxyProviders[i] = provider with { SecretId = SecretReference.New(clock).Value };
            }
            for (var i = 0; i < snapshot.RuleProviders.Length; i++)
            {
                if (snapshot.RuleProviders[i] is { SourceKind: ProviderSourceKind.Remote, SecretId: null } provider)
                    snapshot.RuleProviders[i] = provider with { SecretId = SecretReference.New(clock).Value };
            }
            return UnitResult.Success();
        });

    internal static bool ValidName(string value) =>
        ProxyName.Create(value).TryGetValue(out var proxy) && proxy.Value == value && value != "."
        && !value.Contains('/') && !value.Contains('\\') && !value.Contains("..", StringComparison.Ordinal);
}
