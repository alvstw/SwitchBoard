using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Routing;

internal sealed record GroupSelection(ProxyGroupSpec Group, IReadOnlyList<string> Members,
    string? Selected, RoutingSelectionSource Source);

internal sealed record GlobalSelection(string? ConfiguredTarget, IReadOnlyList<string> Candidates,
    string? Selected, RoutingSelectionSource Source);

internal sealed record RouteResolution(IReadOnlyList<string> Chain, string? Destination, RoutingResolutionStatus Status);

internal sealed class RoutingGraph
{
    internal const string GlobalSelectorName = "GLOBAL";
    private readonly Dictionary<string, GroupSelection> _groups = new(StringComparer.Ordinal);
    private readonly HashSet<string> _exits = new(StringComparer.Ordinal);
    internal IEnumerable<GroupSelection> Groups => _groups.Values;
    internal IEnumerable<string> Exits => _exits;
    internal GlobalSelection? Global { get; private set; }

    internal static IReadOnlyList<string> GlobalCandidates(NetworkConfiguration config) => config.BuildGlobalCandidates();

    internal static Result<RoutingGraph> Create(NetworkConfiguration config, LiveProxyGroupsSnapshot? live)
    {
        var graph = new RoutingGraph();
        foreach (var exit in config.Exits) graph._exits.Add(exit.Name.Value);
        foreach (var group in config.ProxyGroups)
        {
            var name = group.Name.Value;
            var members = group.Proxies.Select(p => p.Value).ToList();
            var observed = live?.Groups.GetValueOrDefault(name);
            if (observed is not null)
            {
                if (observed.Count > 1024 || observed.Any(p => !RoutingHandlers.ValidName(p)))
                    return new ProtocolViolationError("Invalid group membership returned by the supervisor.");
                if (group.UseProviders.Count > 0)
                    members = members.Union(observed, StringComparer.Ordinal).ToList();
            }

            var selected = live?.Selected.GetValueOrDefault(name);
            RoutingSelectionSource source;
            if (!string.IsNullOrEmpty(selected))
            {
                if (!members.Contains(selected) || observed is not null && !observed.Contains(selected))
                    return new ProtocolViolationError("Selected proxy is not a group member.");
                source = RoutingSelectionSource.Observed;
            }
            else if (members.Count == 1 && (group.UseProviders.Count == 0 || observed?.Count == 1)
                && (observed is null || observed.Count == 1 && observed[0] == members[0]))
            {
                selected = members[0];
                source = RoutingSelectionSource.Inferred;
            }
            else
            {
                selected = null;
                source = observed is null ? RoutingSelectionSource.Unavailable : RoutingSelectionSource.Unresolved;
            }
            graph._groups.Add(name, new(group, members, selected, source));
        }

        foreach (var group in graph.Groups)
            foreach (var member in group.Members)
                if (!graph._groups.ContainsKey(member) && !IsBuiltIn(member)) graph._exits.Add(member);

        if (config.Basic.Mode == RoutingMode.Global)
        {
            var candidates = config.BuildGlobalCandidates();
            var observed = live?.Groups.GetValueOrDefault(GlobalSelectorName);
            if (observed is not null && (observed.Count > 1024 || observed.Any(p => !RoutingHandlers.ValidName(p))))
                return new ProtocolViolationError("Invalid Global selector membership returned by the supervisor.");

            var selected = live?.Selected.GetValueOrDefault(GlobalSelectorName);
            RoutingSelectionSource source;
            if (!string.IsNullOrEmpty(selected))
            {
                var allowed = config.Basic.GlobalTarget is not null
                    ? candidates.Contains(selected, StringComparer.Ordinal)
                    : (observed is not null || candidates.Contains(selected, StringComparer.Ordinal) || IsBuiltIn(selected));
                if (!RoutingHandlers.ValidName(selected)
                    || !allowed
                    || (observed is not null && !observed.Contains(selected, StringComparer.Ordinal)))
                    return new ProtocolViolationError("Selected global target is not a configured candidate.");
                source = RoutingSelectionSource.Observed;
            }
            else if (config.Basic.GlobalTarget is not null && candidates.Count == 1 && (observed is null || (observed.Count == 1 && observed[0] == candidates[0])))
            {
                selected = candidates[0];
                source = RoutingSelectionSource.Inferred;
            }
            else
            {
                selected = null;
                source = observed is null ? RoutingSelectionSource.Unavailable : RoutingSelectionSource.Unresolved;
            }

            graph.Global = new(config.Basic.GlobalTarget?.Value, candidates, selected, source);
        }

        return graph;
    }

    internal GlobalRoutingStateDto BuildGlobalState(NetworkConfiguration config, DateTimeOffset? observedAtUtc)
    {
        if (Global is null)
        {
            return new GlobalRoutingStateDto(
                config.Basic.Mode,
                config.Basic.GlobalTarget?.Value,
                null,
                RoutingSelectionSource.Unavailable,
                null,
                RoutingResolutionStatus.Unresolved,
                [],
                GlobalCandidates(config),
                null);
        }

        var route = Global.Selected is null ? null : Resolve(Global.Selected);
        return new GlobalRoutingStateDto(
            config.Basic.Mode,
            Global.ConfiguredTarget,
            Global.Selected,
            Global.Source,
            route?.Destination,
            route?.Status ?? RoutingResolutionStatus.Unresolved,
            route?.Chain ?? [],
            Global.Candidates,
            Global.Source == RoutingSelectionSource.Observed ? observedAtUtc : null);
    }

    internal static bool IsBuiltIn(string name) =>
        name.Equals("DIRECT", StringComparison.OrdinalIgnoreCase) || name.Equals("REJECT", StringComparison.OrdinalIgnoreCase);

    internal RouteResolution Resolve(string target)
    {
        var chain = new List<string>();
        var visited = new HashSet<string>(StringComparer.Ordinal);
        while (_groups.TryGetValue(target, out var group))
        {
            if (!visited.Add(target)) return new(chain, null, RoutingResolutionStatus.Cycle);
            chain.Add(target);
            if (group.Selected is null) return new(chain, null, RoutingResolutionStatus.Unresolved);
            target = group.Selected;
        }

        if (target.Equals("DIRECT", StringComparison.OrdinalIgnoreCase))
            return new(chain, "DIRECT", RoutingResolutionStatus.Direct);
        if (target.Equals("REJECT", StringComparison.OrdinalIgnoreCase))
            return new(chain, "REJECT", RoutingResolutionStatus.Reject);
        return _exits.Contains(target) ? new(chain, target, RoutingResolutionStatus.Resolved)
            : new(chain, null, RoutingResolutionStatus.Unresolved);
    }

    internal ProxyGroupSummaryDto[] Summaries() => Groups.Select(g =>
    {
        var route = Resolve(g.Group.Name.Value);
        return new ProxyGroupSummaryDto(g.Group.Id, g.Group.Name.Value, g.Selected ?? string.Empty,
            g.Members, g.Source, route.Destination, route.Status, g.Group.Kind);
    }).ToArray();
}
