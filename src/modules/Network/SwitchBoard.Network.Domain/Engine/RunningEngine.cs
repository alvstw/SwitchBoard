using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The engine as it is running now: what it said of itself in one reading, for the leak audit. Everything here
/// is in the model's words. What the engine did not say, or said in a way that could not be read, is held as
/// not told, each thing by itself, so that one of them costs one check and not the audit.
/// </summary>
/// <param name="Version">The engine's version as it names it, or <c>unknown</c>.</param>
/// <param name="Ipv6">Whether the engine's own IPv6 is on.</param>
/// <param name="DebugLogLevel">Whether the engine's log level is its debug level.</param>
/// <param name="Rules">The rules in the engine's order.</param>
public sealed record RunningEngine(
    string Version,
    Told<RoutingMode> Mode,
    RunningTunnel Tunnel,
    RunningInbound Inbound,
    Told<bool> Ipv6,
    Told<bool> DebugLogLevel,
    Told<IReadOnlyList<RunningRule>> Rules,
    Told<RunningProxies> Proxies);

/// <param name="Enabled">Whether the tunnel is on.</param>
/// <param name="SetsRoutes">Whether the engine sets this Mac's routes to the tunnel, so that traffic enters it.</param>
/// <param name="HasIpv6Address">Whether the tunnel has an IPv6 address of its own. Without one it carries no IPv6.</param>
/// <param name="ForwardsIcmpEcho">Whether the tunnel sends ICMP echo on directly, in place of answering it itself.</param>
public sealed record RunningTunnel(
    Told<bool> Enabled,
    Told<bool> SetsRoutes,
    Told<bool> HasIpv6Address,
    Told<bool> ForwardsIcmpEcho);

/// <param name="OpenPorts">The inbound ports that are open: the proxy port and the ones for a single protocol.</param>
/// <param name="OtherMachinesMayConnect">Whether the inbound ports accept connections from other machines.</param>
/// <param name="EveryOtherMachineAuthenticates">Whether every other machine is asked for a user name and password.</param>
/// <param name="OtherServers">The protocols the engine runs a server of its own for, besides the inbound ports.</param>
public sealed record RunningInbound(
    Told<IReadOnlyList<int>> OpenPorts,
    Told<bool> OtherMachinesMayConnect,
    Told<bool> EveryOtherMachineAuthenticates,
    Told<IReadOnlyList<string>> OtherServers);

/// <summary>One rule: connections like this go to that proxy.</summary>
/// <param name="Index">Where the rule stands, counted from 0 as the engine counts.</param>
/// <param name="Target">The proxy the rule names. Null for a rule that hands over to a set of sub-rules.</param>
/// <param name="SwitchedOff">Whether the rule has been switched off while the engine runs. The engine passes over it.</param>
/// <param name="EngineSays">The rule in the engine's own words.</param>
public sealed record RunningRule(int Index, RuleReach Reach, ProxyName? Target, bool SwitchedOff, EngineWords EngineSays);

/// <summary>Which connections a rule matches, as far as the leak audit has to know.</summary>
public enum RuleReach
{
    /// <summary>Some connections, by a name, an address, a port, or whatever else. Also a kind of rule SwitchBoard does not know.</summary>
    SomeConnections = 0,

    /// <summary>Every UDP connection, and nothing else.</summary>
    AllUdp = 1,

    /// <summary>TCP only: it never matches UDP.</summary>
    NoUdp = 2,

    /// <summary>Everything. This is the final match: it takes what no other rule matched.</summary>
    Everything = 3,

    /// <summary>It hands over to a set of sub-rules, whose proxies the engine does not list.</summary>
    ThroughSubRules = 4,
}

/// <summary>One proxy as the engine lists it: anything the engine can hand a connection to.</summary>
/// <param name="CarriesUdp">Whether it carries UDP now, as the engine itself decides it. Null when it did not say.</param>
/// <param name="Members">For a group, its members in the engine's order.</param>
/// <param name="Selected">For a group, the member it uses now. Null for a group that spreads connections over its members.</param>
/// <param name="EngineSays">The proxy in the engine's own words.</param>
public sealed record RunningProxy(
    ProxyName Name,
    ProxyKind Kind,
    bool? CarriesUdp,
    IReadOnlyList<ProxyName> Members,
    ProxyName? Selected,
    EngineWords EngineSays);

/// <summary>What handing a connection to a proxy does.</summary>
public enum ProxyKind
{
    /// <summary>A kind SwitchBoard does not know. Nothing is concluded from it.</summary>
    Unknown = 0,

    /// <summary>The engine's own direct connection.</summary>
    Direct = 1,

    /// <summary>The engine's way of refusing.</summary>
    Refusal = 2,

    /// <summary>The engine goes on to the next rule.</summary>
    PassesOn = 3,

    /// <summary>What the engine puts in a group that has no member. It leaves directly.</summary>
    EmptyGroupStandIn = 4,

    /// <summary>The engine answers what is sent there itself, as it does for DNS.</summary>
    AnswersItself = 5,

    /// <summary>A proxy group.</summary>
    Group = 6,

    /// <summary>An exit: it leaves through another machine.</summary>
    Exit = 7,
}

/// <summary>Every proxy the engine lists, by name.</summary>
public sealed record RunningProxies(IReadOnlyDictionary<ProxyName, RunningProxy> ByName)
{
    /// <summary>How many groups inside groups a selection is followed through. A selection that goes round in a circle ends there.</summary>
    public const int MaxHops = 16;

    public IEnumerable<RunningProxy> Groups => ByName.Values.Where(proxy => proxy.Kind == ProxyKind.Group);

    public RunningProxy? Find(ProxyName? name) => name is not null && ByName.TryGetValue(name, out var proxy) ? proxy : null;

    /// <summary>
    /// A proxy, and then, for a group, the member it uses now, and so on through any groups inside it. It stops at
    /// a proxy that is not a group, at a name the engine does not list, at a group without a selection, and
    /// after <see cref="MaxHops"/> groups.
    /// </summary>
    public IEnumerable<RunningProxy> Chain(ProxyName? name)
    {
        var next = Find(name);
        for (var hops = 0; next is not null && hops <= MaxHops; hops++)
        {
            yield return next;
            next = next.Kind == ProxyKind.Group ? Find(next.Selected) : null;
        }
    }

    /// <summary>
    /// Where a connection handed to each proxy can end. A group that uses one member ends where that member
    /// does. A group that spreads connections over its members ends wherever any of them does, because the
    /// engine picks one for each connection. Worked out once for all of them, so that asking for one costs
    /// nothing more, however many rules name it.
    /// </summary>
    /// <remarks>
    /// A group is settled once what it leads to is, one layer of groups in each round, for
    /// <see cref="MaxHops"/> rounds. What is left then goes round in a circle or lies deeper than is followed,
    /// and is <see cref="ProxyEnds.NotFollowed"/>. It is never guessed at.
    /// </remarks>
    public ProxyEndings Ends()
    {
        var ends = new Dictionary<ProxyName, ProxyEnds>(ByName.Count);
        var groups = new List<RunningProxy>();
        foreach (var proxy in ByName.Values)
        {
            if (proxy.Kind == ProxyKind.Group)
            {
                groups.Add(proxy);
            }
            else
            {
                ends[proxy.Name] = proxy.Kind switch
                {
                    ProxyKind.Direct or ProxyKind.EmptyGroupStandIn => ProxyEnds.Directly,
                    ProxyKind.Refusal => ProxyEnds.Refused,
                    ProxyKind.PassesOn => ProxyEnds.PassedOn,
                    ProxyKind.Exit or ProxyKind.AnswersItself => ProxyEnds.Carried,
                    _ => ProxyEnds.NotFollowed,
                };
            }
        }

        var settled = new List<(RunningProxy Group, ProxyEnds Ends)>();
        for (var round = 1; round <= MaxHops && groups.Count > 0; round++)
        {
            // From what the round before settled, and nothing of this one: a group is settled in the round of
            // its depth, in whatever order the engine listed the groups.
            settled.Clear();
            foreach (var group in groups)
            {
                if (EndsOf(group, ends) is { } known)
                {
                    settled.Add((group, known));
                }
            }

            if (settled.Count == 0)
            {
                break;
            }

            foreach (var (group, known) in settled)
            {
                ends[group.Name] = known;
            }

            groups.RemoveAll(group => ends.ContainsKey(group.Name));
        }

        foreach (var group in groups)
        {
            ends[group.Name] = ProxyEnds.NotFollowed;
        }

        return new ProxyEndings(ends);
    }

    /// <summary>Where a group ends, when everything it leads to is settled. Null while some of it is not.</summary>
    private ProxyEnds? EndsOf(RunningProxy group, Dictionary<ProxyName, ProxyEnds> ends)
    {
        if (group.Selected is { } selected)
        {
            return EndOf(selected, ends);
        }

        // The engine sends directly what is routed to a group that has no member.
        var all = group.Members.Count == 0 ? ProxyEnds.Directly : ProxyEnds.None;
        foreach (var member in group.Members)
        {
            if (EndOf(member, ends) is not { } known)
            {
                return null;
            }

            all |= known;
        }

        return all;
    }

    private ProxyEnds? EndOf(ProxyName name, Dictionary<ProxyName, ProxyEnds> ends) =>
        ends.TryGetValue(name, out var known) ? known : ByName.ContainsKey(name) ? null : ProxyEnds.NotFollowed;
}

/// <summary>
/// Where a connection handed to a proxy can end. One of these for anything but a group that spreads connections
/// over its members, which can end in as many ways as its members do.
/// </summary>
[Flags]
public enum ProxyEnds
{
    /// <summary>Nowhere.</summary>
    None = 0,

    /// <summary>It leaves directly: by the engine's own direct connection, or by what the engine puts in a group that has no member.</summary>
    Directly = 1,

    /// <summary>It is refused.</summary>
    Refused = 2,

    /// <summary>The engine goes on to the next rule.</summary>
    PassedOn = 4,

    /// <summary>It is carried: it leaves through an exit, or the engine answers it itself.</summary>
    Carried = 8,

    /// <summary>
    /// It cannot be followed: a kind SwitchBoard does not know, a name the engine does not list, a selection
    /// that goes round in a circle, or more groups inside groups than are followed.
    /// </summary>
    NotFollowed = 16,
}

/// <summary>Where every proxy the engine lists can end, as <see cref="RunningProxies.Ends"/> worked it out.</summary>
public sealed class ProxyEndings(IReadOnlyDictionary<ProxyName, ProxyEnds> ends)
{
    /// <summary>Where a name can end. A name the engine does not list cannot be followed.</summary>
    public ProxyEnds Of(ProxyName? name) => name is not null && ends.TryGetValue(name, out var known) ? known : ProxyEnds.NotFollowed;
}
