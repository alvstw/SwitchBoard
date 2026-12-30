using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Routing;

public sealed partial class RoutingHandlers
{
    public async ValueTask<Result<RoutingMapSnapshotDto>> GetRoutingMapAsync(
        GetRoutingMapQuery query, CancellationToken cancellationToken = default)
    {
        await _selectionGate.WaitAsync(cancellationToken);
        try { return await ReadMapAsync(query, cancellationToken); }
        finally { _selectionGate.Release(); }
    }

    private async ValueTask<Result<RoutingMapSnapshotDto>> ReadMapAsync(GetRoutingMapQuery query, CancellationToken ct)
    {
        var state = await store.GetRevisionStateAsync(ct);
        if (state.IsFailure) return state.Error;
        if (state.Value.ActiveRevisionNumber is not { } revision)
            return query.Cursor is null ? new NotFoundError("No active configuration.") : StaleCursor();
        var active = await store.LoadActiveAsync(ct);
        if (active.IsFailure) return active.Error;
        if (active.Value is not { } config) return new ConflictError("Active configuration is unavailable.");
        var row = await store.GetRevisionAsync(revision, ct);
        if (row.IsFailure) return row.Error;
        if (row.Value is null || row.Value.RevisionNumber != revision)
            return new ConflictError("Active revision is unavailable.");

        var before = await supervisor.GetStatusAsync(ct);
        if (before.IsFailure && before.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout)) return before.Error;
        var status = before.IsSuccess ? before.Value : null;
        var generation = status?.EngineGeneration ?? 0;
        var effective = status?.InFlightRevision ?? (status?.ActiveRevision > 0 ? status.ActiveRevision : (long?)null);
        LiveProxyGroupsSnapshot? live = null;
        DateTimeOffset? observed = null;
        if (status is { EnginePhase: EnginePhase.Running, InFlightRevision: null } && status.ActiveRevision == revision)
        {
            var read = await supervisor.ListProxyGroupsDetailedAsync(ct);
            if (read.IsFailure && read.Error.Code is not (ErrorCode.Unavailable or ErrorCode.Timeout)) return read.Error;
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
                return new ConflictError("Engine changed during routing map read.");
        }
        var current = await store.GetRevisionStateAsync(ct);
        if (current.IsFailure) return current.Error;
        if (current.Value != state.Value) return new ConflictError("Revision changed during routing map read.");
        var graph = RoutingGraph.Create(config, live);
        if (graph.IsFailure) return graph.Error;

        // Selections and provider membership may also change without a manual command.
        var freshness = live is not null ? "Live" : effective != revision && status is not null ? "Stale" : "Unavailable";
        var fingerprint = Fingerprint(graph.Value, effective, freshness);
        if (_lastObservation is not null && _lastObservation != fingerprint) _selectionVersion++;
        _lastObservation = fingerprint;
        var id = FormattableString.Invariant($"{revision}-{generation}-{_selectionVersion}");
        var offset = 0;
        if (query.Cursor is { } cursor && (!cursor.StartsWith(id + ":", StringComparison.Ordinal)
            || !int.TryParse(cursor.AsSpan(id.Length + 1), NumberStyles.None, CultureInfo.InvariantCulture, out offset)
            || offset >= config.Rules.Count)) return StaleCursor();

        var projection = Project(config, graph.Value, query.CallerPermission == AccessPermission.Administer,
            offset, Math.Clamp(query.Limit, 1, 500), observed);
        var end = offset + projection.Rules.Count;
        var more = end < config.Rules.Count;
        return new RoutingMapSnapshotDto(id, config.Basic.Mode, revision, effective, generation, _selectionVersion,
            row.Value.CreatedAtUtc, observed, freshness, config.Rules.Count, projection.Rules.Count,
            more ? FormattableString.Invariant($"{id}:{end}") : null, more, projection.Counts,
            projection.Rules, projection.Groups, projection.Destinations,
            config.Basic.Mode == RoutingMode.Global ? graph.Value.BuildGlobalState(config, observed) : null);
    }

    private static ConflictError StaleCursor() => new("Routing cursor is stale or invalid. Reload the first page.");

    private static string Fingerprint(RoutingGraph graph, long? effective, string freshness)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(string value) => hash.AppendData(Encoding.UTF8.GetBytes(value + "\0"));
        Add(freshness);
        Add(effective?.ToString(CultureInfo.InvariantCulture) ?? "");
        foreach (var group in graph.Groups)
        {
            Add(group.Group.Name.Value);
            Add(group.Selected ?? "");
            Add(group.Source.ToString());
            foreach (var member in group.Members) Add(member);
            Add("");
        }
        if (graph.Global is { } global)
        {
            Add(RoutingGraph.GlobalSelectorName);
            Add(global.ConfiguredTarget ?? "");
            Add(global.Selected ?? "");
            Add(global.Source.ToString());
            foreach (var candidate in global.Candidates) Add(candidate);
            Add("");
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private sealed record Projection(IReadOnlyList<RoutingRuleMapEntryDto> Rules,
        IReadOnlyList<RoutingGroupMapEntryDto> Groups, IReadOnlyList<RoutingDestinationMapEntryDto> Destinations,
        IReadOnlyDictionary<string, int> Counts);

    private static Projection Project(NetworkConfiguration config, RoutingGraph graph, bool disclose,
        int offset, int limit, DateTimeOffset? observed)
    {
        // SECURITY INVARIANT: All map references, including counts and nested chains, use the same opaque IDs.
        // Group and exit labels are visible to Observe callers (ADR-016 Decision 1C), while rule matchers
        // and exit server/port/protocol details remain strictly Administer-gated.
        var groups = graph.Groups.ToDictionary(g => g.Group.Name.Value, StringComparer.Ordinal);
        var exits = config.Exits.ToDictionary(e => e.Name.Value, StringComparer.Ordinal);
        var ids = new Dictionary<string, string>(StringComparer.Ordinal);
        var number = 0;
        foreach (var name in groups.Keys) ids.Add(name, FormattableString.Invariant($"group-{++number:D2}"));
        number = 0;
        foreach (var name in graph.Exits) ids.Add(name, FormattableString.Invariant($"exit-{++number:D2}"));
        string Id(string name) => RoutingGraph.IsBuiltIn(name) ? name.ToUpperInvariant() : ids[name];
        string Label(string name) => name;

        var paths = groups.Keys.ToDictionary(name => name, graph.Resolve, StringComparer.Ordinal);
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var rule in config.Rules)
        {
            var name = rule.Target.Value;
            var destination = Id(paths.GetValueOrDefault(name)?.Destination ?? name);
            counts[destination] = counts.GetValueOrDefault(destination) + 1;
        }

        var rules = config.Rules.Skip(offset).Take(limit).Select((rule, i) =>
        {
            var target = rule.Target.Value;
            var targetKind = groups.ContainsKey(target) ? "Group" : RoutingGraph.IsBuiltIn(target)
                ? Id(target) == "DIRECT" ? "Direct" : "Reject" : "Exit";
            var leaf = rule as LeafRoutingRule;
            var kind = leaf?.Kind ?? ((CompoundRoutingRule)rule).Operator;
            return new RoutingRuleMapEntryDto(offset + i, Id(target), targetKind,
                disclose ? kind.ToString() : "restricted", disclose ? kind : null,
                disclose ? leaf?.Value : null, disclose && leaf is { NoResolve: true });
        }).ToArray();

        var entries = groups.Select(pair =>
        {
            var (name, selection) = pair;
            var path = paths[name];
            return new RoutingGroupMapEntryDto(Id(name), Label(name), selection.Group.Kind,
                selection.Members.Select(Id).ToArray(), selection.Selected is null ? null : Id(selection.Selected),
                selection.Source, selection.Source == RoutingSelectionSource.Observed ? observed : null,
                path.Status, path.Chain.Select(Id).ToArray());
        }).ToArray();
        var destinations = graph.Exits.Append("DIRECT").Append("REJECT").Select(name =>
        {
            var exit = disclose ? exits.GetValueOrDefault(name) : null;
            var kind = name switch
            {
                "DIRECT" => RoutingDestinationKind.Direct,
                "REJECT" => RoutingDestinationKind.Reject,
                _ => RoutingDestinationKind.Exit,
            };
            return new RoutingDestinationMapEntryDto(Id(name), Label(name), kind, exit?.Protocol,
                exit?.Port.Value, exit?.Server.Value, exit?.SecretRef is not null, counts.GetValueOrDefault(Id(name)));
        }).ToArray();
        return new(rules, entries, destinations, counts);
    }
}
