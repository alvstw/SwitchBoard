using System.Globalization;
using System.Net;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Engine;
using static SwitchBoard.Network.Contracts.Routing.PredicateTruth;

namespace SwitchBoard.Network.Application.Routing;

// SECURITY INVARIANT: The evaluator receives values only. Missing facts cannot trigger live lookups.
internal sealed class RouteTracer(RouteTraceRequestDto request, string host, NetworkCidr? address)
{
    private const StringComparison IgnoreCase = StringComparison.OrdinalIgnoreCase;
    private readonly HashSet<string> _missing = new(StringComparer.Ordinal);
    private readonly HashSet<string> _unsupported = new(StringComparer.Ordinal);

    internal static Result<RouteTraceResultDto> Trace(
        NetworkConfiguration config,
        RouteTraceRequestDto request,
        long? revision,
        LiveProxyGroupsSnapshot? live = null,
        long engineGeneration = 0)
    {
        var mode = config.Basic.Mode;
        // An offline snapshot has no observed engine generation.
        RouteTraceResultDto Empty(RouteTraceOutcome outcome, IReadOnlyList<string>? missing = null) =>
            new(revision, 0, mode, outcome, null, [], [], missing ?? [], [],
                outcome == RouteTraceOutcome.LocalBypass, [], null, RoutingResolutionStatus.Unresolved);

        if (!HostEndpoint.Create(request.Input).TryGetValue(out var endpoint)
            || request.DstPort is < 1 or > 65535
            || request.Network is { } protocol && !protocol.Equals("tcp", IgnoreCase) && !protocol.Equals("udp", IgnoreCase)
            || request.ProcessName is { } process && (string.IsNullOrWhiteSpace(process) || process.Length > 512 || process.Any(char.IsControl)))
            return Empty(RouteTraceOutcome.InvalidInput);
        if (mode == RoutingMode.Direct) return Empty(RouteTraceOutcome.ModeInapplicable);

        var host = endpoint.Value.TrimEnd('.');
        NetworkCidr? address = null;
        if (endpoint.IsIpLiteral)
        {
            var ip = IPAddress.Parse(host);
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (!NetworkCidr.Create($"{ip}/{(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128)}")
                .TryGetValue(out address)) return Empty(RouteTraceOutcome.InvalidInput);
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
                || address.IsPrivateNonLinkLocal() || ip.IsIPv6LinkLocal || ip.GetAddressBytes() is [169, 254, _, _])
                return Empty(RouteTraceOutcome.LocalBypass);
        }
        else if (Suffix(host, "localhost") || Suffix(host, "local"))
            return Empty(RouteTraceOutcome.LocalBypass);

        if (mode == RoutingMode.Global)
        {
            var graph = RoutingGraph.Create(config, live);
            if (graph.IsFailure) return graph.Error;
            var observedTarget = graph.Value.Global?.Source == RoutingSelectionSource.Observed
                ? graph.Value.Global.Selected
                : null;
            var effectiveTarget = observedTarget ?? config.Basic.GlobalTarget?.Value;
            if (effectiveTarget is null)
                return Empty(RouteTraceOutcome.Inconclusive, ["LiveGlobalSelection"]);
            var route = graph.Value.Resolve(effectiveTarget);
            string[] missing = observedTarget is null ? ["LiveGlobalSelection"] : [];
            return new RouteTraceResultDto(
                revision,
                observedTarget is null ? 0 : engineGeneration,
                RoutingMode.Global,
                RouteTraceOutcome.Matched,
                null,
                [],
                [],
                missing,
                [],
                false,
                route.Chain,
                route.Destination,
                route.Status);
        }

        return new RouteTracer(request, host, address).Evaluate(config, revision);
    }

    private Result<RouteTraceResultDto> Evaluate(NetworkConfiguration config, long? revision)
    {
        var steps = new List<RouteTraceStepDto>();
        var skipped = new List<int>();
        int? winner = null;
        var uncertain = false;
        for (var index = 0; index < config.Rules.Count; index++)
        {
            var rule = config.Rules[index];
            var kind = rule is LeafRoutingRule leaf ? leaf.Kind : ((CompoundRoutingRule)rule).Operator;
            var truth = rule is LeafRoutingRule simple
                ? Leaf(kind, simple.Value, simple.NoResolve, winner is null)
                : Compound(kind, ((CompoundRoutingRule)rule).Conditions, winner is null);
            if (winner.HasValue)
            {
                if (truth == True) skipped.Add(index);
                continue;
            }

            steps.Add(new(index, kind, truth, truth switch
            {
                True => "Matched",
                False => "NoMatch",
                _ => "MissingEvidence",
            }, rule.Target.Value));
            if (truth == Unknown) uncertain = true;
            if (truth != True) continue;
            // A possibly matching predecessor prevents this and every later rule from winning.
            if (uncertain) break;
            winner = index;
        }

        RouteResolution? route = null;
        if (winner is { } selected)
        {
            var graph = RoutingGraph.Create(config, null);
            if (graph.IsFailure) return graph.Error;
            route = graph.Value.Resolve(config.Rules[selected].Target.Value);
        }
        return new RouteTraceResultDto(revision, 0, config.Basic.Mode,
            winner.HasValue ? RouteTraceOutcome.Matched : RouteTraceOutcome.Inconclusive, winner, steps, skipped,
            _missing.ToArray(), _unsupported.ToArray(), false, route?.Chain ?? [], route?.Destination,
            route?.Status ?? RoutingResolutionStatus.Unresolved);
    }

    private PredicateTruth Compound(RuleKind op, IReadOnlyList<RuleCondition> conditions, bool record)
    {
        var result = op == RuleKind.And ? True : False;
        foreach (var condition in conditions)
        {
            var value = condition switch
            {
                LeafRuleCondition leaf => Leaf(leaf.Kind, leaf.Value, leaf.NoResolve, record),
                CompoundRuleCondition nested => Compound(nested.Operator, nested.Conditions, record),
                _ => Unknown,
            };
            if (op == RuleKind.Not) return value switch { True => False, False => True, _ => Unknown };
            if (op == RuleKind.And && value == False || op == RuleKind.Or && value == True) return value;
            if (value == Unknown) result = Unknown;
        }
        return result;
    }

    private PredicateTruth Leaf(RuleKind kind, string? value, bool noResolve, bool record)
    {
        static PredicateTruth Truth(bool matches) => matches ? True : False;
        PredicateTruth Missing(string reason)
        {
            if (record) _missing.Add(reason);
            return Unknown;
        }

        switch (kind)
        {
            case RuleKind.Match: return True;
            case RuleKind.Domain: return Truth(address is null && host.Equals(value, IgnoreCase));
            case RuleKind.DomainSuffix: return Truth(address is null && Suffix(host, value!.TrimStart('.')));
            case RuleKind.DomainKeyword: return Truth(address is null && host.Contains(value!, IgnoreCase));
            case RuleKind.IpCidr:
            case RuleKind.IpCidr6:
                if (address is null) return noResolve ? False : Missing("IpAddress");
                return Truth(NetworkCidr.Create(value).Value.Contains(address));
            case RuleKind.ProcessName:
                return request.ProcessName is null ? Missing(nameof(request.ProcessName)) : Truth(request.ProcessName.Equals(value, IgnoreCase));
            case RuleKind.Network:
                return request.Network is null ? Missing(nameof(request.Network)) : Truth(request.Network.Equals(value, IgnoreCase));
            case RuleKind.DstPort:
                if (request.DstPort is not { } port) return Missing(nameof(request.DstPort));
                var range = value!.Split('-');
                return Truth(port >= int.Parse(range[0], CultureInfo.InvariantCulture)
                    && port <= int.Parse(range[^1], CultureInfo.InvariantCulture));
            default:
                if (record) _unsupported.Add(kind.ToString());
                return Missing(kind.ToString());
        }
    }

    private static bool Suffix(string hostName, string suffix) =>
        hostName.Equals(suffix, IgnoreCase) || hostName.EndsWith("." + suffix, IgnoreCase);
}
