using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Tests.Engine;

/// <summary>
/// Readings of an engine, made up, for the leak audit's tests. <see cref="Good"/> is an engine in which every
/// check that can be told is in order; a test takes one thing away from it, or changes one.
/// </summary>
internal static class Running
{
    /// <summary>What stands in for the engine's own words where a test does not care what they are.</summary>
    public const string Says = "as the engine says it";

    public static ProxyName Name(string value) => ProxyName.Create(value).Value;

    /// <summary>The engine's words where both tellings are the same, which is what a test of the rules mostly needs.</summary>
    public static EngineWords Words(string says) => EngineWords.ForAll(says);

    public static Told<T> Said<T>(T value, string says = Says) => Told<T>.Of(value, Words(says));

    public static Told<T> NotSaid<T>(LeakNotToldReason why = LeakNotToldReason.NotAnswered, string says = "") => Told<T>.Not(why, Words(says));

    public static RunningProxy Direct { get; } = new(Name("DIRECT"), ProxyKind.Direct, true, [], null, Words("proxies.DIRECT: Direct, udp: true"));

    public static RunningProxy Refusal { get; } = new(Name("REJECT"), ProxyKind.Refusal, true, [], null, Words("proxies.REJECT: Reject, udp: true"));

    public static RunningProxy PassesOn { get; } = new(Name("PASS"), ProxyKind.PassesOn, true, [], null, Words("proxies.PASS: Pass, udp: true"));

    /// <summary>What the engine puts in a group that has no member.</summary>
    public static RunningProxy StandIn { get; } = new(Name("COMPATIBLE"), ProxyKind.EmptyGroupStandIn, true, [], null, Words("proxies.COMPATIBLE: Compatible, udp: true"));

    public static RunningProxy Exit(string name, bool? udp = true, ProxyKind kind = ProxyKind.Exit) =>
        new(Name(name), kind, udp, [], null, Words($"proxies.{name}: WireGuard, udp: {udp}"));

    /// <summary>A group. Its own word on UDP is the engine's, and is what the engine goes by.</summary>
    public static RunningProxy Group(string name, string? selected, bool? udp, params string[] members) =>
        new(Name(name), ProxyKind.Group, udp, [.. members.Select(Name)], selected is null ? null : Name(selected), Words($"proxies.{name}: Selector, udp: {udp}"));

    public static Told<RunningProxies> Proxies(params RunningProxy[] proxies) =>
        Said(new RunningProxies(proxies.ToDictionary(proxy => proxy.Name)), $"proxies: {proxies.Length}");

    public static RunningRule Rule(int index, RuleReach reach, string? target, bool switchedOff = false) =>
        new(index, reach, target is null ? null : Name(target), switchedOff, Words($"rules[{index}]: {reach},{target}"));

    /// <summary>Rules in the order given: each is "reach, proxy", and stands at the index it has here.</summary>
    public static Told<IReadOnlyList<RunningRule>> Rules(params (RuleReach Reach, string? Target)[] rules) =>
        Rules([.. rules.Select((rule, index) => Rule(index, rule.Reach, rule.Target))]);

    public static Told<IReadOnlyList<RunningRule>> Rules(params RunningRule[] rules) =>
        Said<IReadOnlyList<RunningRule>>(rules, $"rules: {rules.Length}");

    /// <summary>
    /// An engine as an installation leaves it: rules applied, the tunnel on with its routes and an IPv6 address,
    /// the proxy port for this Mac only, two exits behind one group, and a final match.
    /// </summary>
    public static RunningEngine Good { get; } = new(
        "1.19.31",
        Said(RoutingMode.Rule, "mode: rule"),
        new RunningTunnel(
            Said(true, "tun.enable: true"),
            Said(true, "tun.auto-route: true"),
            Said(true, "tun.inet6-address: fdfe:dcba:9876::1/126"),
            Said(false, "tun.disable-icmp-forwarding: true")),
        new RunningInbound(
            Said<IReadOnlyList<int>>([7890], "mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0"),
            Said(false, "allow-lan: false"),
            Said(false, "authentication: none"),
            Said<IReadOnlyList<string>>([], "ss-config: empty, vmess-config: empty, tuic-server.enable: false")),
        Said(true, "ipv6: true"),
        Said(false, "log-level: info"),
        Rules((RuleReach.SomeConnections, "Exit"), (RuleReach.SomeConnections, "DIRECT"), (RuleReach.Everything, "Exit")),
        Proxies(
            Direct,
            Refusal,
            Exit("tokyo"),
            Exit("seattle"),
            Group("Exit", "tokyo", true, "tokyo", "seattle", "DIRECT")));

    /// <summary>An engine that said nothing that could be read, for one reason.</summary>
    public static RunningEngine Silent(LeakNotToldReason why = LeakNotToldReason.NotAnswered) => new(
        "unknown",
        NotSaid<RoutingMode>(why),
        new RunningTunnel(NotSaid<bool>(why), NotSaid<bool>(why), NotSaid<bool>(why), NotSaid<bool>(why)),
        new RunningInbound(NotSaid<IReadOnlyList<int>>(why), NotSaid<bool>(why), NotSaid<bool>(why), NotSaid<IReadOnlyList<string>>(why)),
        NotSaid<bool>(why),
        NotSaid<bool>(why),
        NotSaid<IReadOnlyList<RunningRule>>(why),
        NotSaid<RunningProxies>(why));

    public static RunningEngine WithRules(this RunningEngine engine, params (RuleReach Reach, string? Target)[] rules) =>
        engine with { Rules = Rules(rules) };

    public static RunningEngine WithProxies(this RunningEngine engine, params RunningProxy[] proxies) =>
        engine with { Proxies = Proxies(proxies) };
}
