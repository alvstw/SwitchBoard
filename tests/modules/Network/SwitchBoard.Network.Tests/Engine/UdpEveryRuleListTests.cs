using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using static SwitchBoard.Network.Tests.Engine.Running;

namespace SwitchBoard.Network.Tests.Engine;

/// <summary>
/// The UDP check against every list of rules there is, up to a length, and against the engine's own way with a
/// connection, written here a second time as a walk of one connection through the rules. The check reasons about
/// every connection at once; the walk takes them one by one. What must always hold is held between the two.
/// </summary>
public sealed class UdpEveryRuleListTests
{
    /// <summary>One kind of rule a list is made of. The first seven are what the check was found wrong on.</summary>
    public enum Kind
    {
        /// <summary>Some connections, to an exit that carries no UDP.</summary>
        ExitWithoutUdp,

        /// <summary>Some connections, to the engine's own direct connection.</summary>
        Direct,

        /// <summary>Some connections, to another exit, which carries UDP.</summary>
        AnotherExit,

        /// <summary>Hands over to a set of sub-rules.</summary>
        SubRules,

        /// <summary>A rule that refuses every UDP connection, switched off.</summary>
        SwitchedOffRefusal,

        /// <summary>Refuses every UDP connection.</summary>
        Refusal,

        /// <summary>The final match, to an exit that carries UDP.</summary>
        FinalMatch,

        /// <summary>A final match that refuses.</summary>
        FinalRefusal,

        /// <summary>A final match to the engine's own direct connection.</summary>
        FinalDirect,

        /// <summary>A final match to an exit that carries no UDP.</summary>
        FinalWithoutUdp,

        /// <summary>A final match to the proxy that passes on.</summary>
        FinalPassesOn,

        /// <summary>Some connections, to a proxy of a kind SwitchBoard does not know.</summary>
        Unknown,

        /// <summary>A final match to a proxy of a kind SwitchBoard does not know.</summary>
        FinalUnknown,

        /// <summary>A rule to the engine's own direct connection, switched off.</summary>
        SwitchedOffDirect,
    }

    private static readonly Kind[] TheSeven =
    [
        Kind.ExitWithoutUdp, Kind.Direct, Kind.AnotherExit, Kind.SubRules, Kind.SwitchedOffRefusal, Kind.Refusal, Kind.FinalMatch,
    ];

    private static readonly Kind[] EveryKind = Enum.GetValues<Kind>();

    private static readonly RunningEngine Engine = Good.WithProxies(
        Direct, Refusal, PassesOn, Exit("tokyo"), Exit("slow", udp: false), Exit("odd", udp: true, ProxyKind.Unknown));

    private static RunningRule Rule(int index, Kind kind) => kind switch
    {
        Kind.ExitWithoutUdp => Running.Rule(index, RuleReach.SomeConnections, "slow"),
        Kind.Direct => Running.Rule(index, RuleReach.SomeConnections, "DIRECT"),
        Kind.AnotherExit => Running.Rule(index, RuleReach.SomeConnections, "tokyo"),
        Kind.SubRules => Running.Rule(index, RuleReach.ThroughSubRules, null),
        Kind.SwitchedOffRefusal => Running.Rule(index, RuleReach.AllUdp, "REJECT", switchedOff: true),
        Kind.Refusal => Running.Rule(index, RuleReach.AllUdp, "REJECT"),
        Kind.FinalMatch => Running.Rule(index, RuleReach.Everything, "tokyo"),
        Kind.FinalRefusal => Running.Rule(index, RuleReach.Everything, "REJECT"),
        Kind.FinalDirect => Running.Rule(index, RuleReach.Everything, "DIRECT"),
        Kind.FinalWithoutUdp => Running.Rule(index, RuleReach.Everything, "slow"),
        Kind.FinalPassesOn => Running.Rule(index, RuleReach.Everything, "PASS"),
        Kind.Unknown => Running.Rule(index, RuleReach.SomeConnections, "odd"),
        Kind.FinalUnknown => Running.Rule(index, RuleReach.Everything, "odd"),
        Kind.SwitchedOffDirect => Running.Rule(index, RuleReach.SomeConnections, "DIRECT", switchedOff: true),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "No rule is made of this."),
    };

    private static LeakCheckOutcome Check(IReadOnlyList<Kind> list) =>
        LeakRules.Look(LeakCheck.Udp, Engine with { Rules = Rules([.. list.Select((kind, index) => Rule(index, kind))]) }, MachineIpv6.NoGlobalAddress);

    // ---- the engine's own way with one connection ------------------------------------------------------------

    /// <summary>How one UDP connection ended.</summary>
    private enum Ended
    {
        /// <summary>A rule took it where the rule says, or it was refused.</summary>
        AsTheRulesSay,

        /// <summary>It passed over a rule whose proxy carries no UDP, and a later rule sent it directly.</summary>
        DirectAfterPassingOver,

        /// <summary>It passed over a rule whose proxy carries no UDP, and a later rule took it to another exit.</summary>
        TakenAfterPassingOver,

        /// <summary>No rule took it, and the engine sent it directly.</summary>
        DirectAtTheEnd,
    }

    private static bool MatchesSome(Kind kind) => kind is Kind.ExitWithoutUdp or Kind.Direct or Kind.AnotherExit or Kind.SubRules or Kind.Unknown;

    private static bool CannotBeFollowed(Kind kind) => kind is Kind.SubRules or Kind.Unknown or Kind.FinalUnknown;

    private static bool SwitchedOff(Kind kind) => kind is Kind.SwitchedOffRefusal or Kind.SwitchedOffDirect;

    /// <summary>
    /// Every way a UDP connection can end in a list of rules, each with whether it was decided by nothing but
    /// rules that can be followed. A connection is told from another by which of the rules for some connections
    /// it matches; a rule that cannot be followed may do anything a rule can do with it.
    /// </summary>
    private static HashSet<(Ended Ended, bool Followed)> Ways(IReadOnlyList<Kind> list)
    {
        var ways = new HashSet<(Ended, bool)>();
        Walk(0, passedOver: false, followed: true);
        return ways;

        void Walk(int index, bool passedOver, bool followed)
        {
            if (index == list.Count)
            {
                ways.Add((Ended.DirectAtTheEnd, followed));
                return;
            }

            var kind = list[index];
            if (SwitchedOff(kind))
            {
                Walk(index + 1, passedOver, followed);
                return;
            }

            // A connection that this rule does not match goes on to the next.
            if (MatchesSome(kind))
            {
                Walk(index + 1, passedOver, followed);
            }

            if (CannotBeFollowed(kind))
            {
                // What it names may carry no UDP, may pass on, or may be anything that takes the connection.
                Walk(index + 1, passedOver: true, followed: false);
                Walk(index + 1, passedOver, followed: false);
                ways.Add((passedOver ? Ended.DirectAfterPassingOver : Ended.AsTheRulesSay, false));
                ways.Add((passedOver ? Ended.TakenAfterPassingOver : Ended.AsTheRulesSay, false));
                return;
            }

            switch (kind)
            {
                case Kind.ExitWithoutUdp or Kind.FinalWithoutUdp:
                    Walk(index + 1, passedOver: true, followed);
                    break;
                case Kind.FinalPassesOn:
                    Walk(index + 1, passedOver, followed);
                    break;
                case Kind.Direct or Kind.FinalDirect:
                    ways.Add((passedOver ? Ended.DirectAfterPassingOver : Ended.AsTheRulesSay, followed));
                    break;
                case Kind.AnotherExit or Kind.FinalMatch:
                    ways.Add((passedOver ? Ended.TakenAfterPassingOver : Ended.AsTheRulesSay, followed));
                    break;
                case Kind.Refusal or Kind.FinalRefusal:
                    ways.Add((Ended.AsTheRulesSay, followed));
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(list), kind, "The walk does not know this rule.");
            }
        }
    }

    // ---- what must always hold --------------------------------------------------------------------------------

    private static string? WhatDoesNotHold(IReadOnlyList<Kind> list)
    {
        var outcome = Check(list);
        var ways = Ways(list);
        var leavesDirectly = ways.Any(way => way is { Followed: true, Ended: Ended.DirectAfterPassingOver or Ended.DirectAtTheEnd });
        var takenElsewhere = ways.Any(way => way is { Followed: true, Ended: Ended.TakenAfterPassingOver });
        var mayGoWrong = ways.Any(way => way.Ended != Ended.AsTheRulesSay);
        var found = (outcome as LeakFinding)?.Kind;

        // A check ends in exactly one of the three ways.
        if (outcome is not (LeakFinding or LeakCheckInOrder or LeakCheckNotTold) || outcome.Check != LeakCheck.Udp)
        {
            return "the check did not end in one of the three ways";
        }

        // SECURITY INVARIANT: nothing is in order while a UDP connection can end another way than the rules say,
        // by a rule that can be followed or by one that cannot.
        if (outcome is LeakCheckInOrder && mayGoWrong)
        {
            return "it is in order, and a UDP connection can end another way than the rules say";
        }

        // SECURITY INVARIANT: a leak that rules which can be followed establish is found, whatever else is there.
        if (leavesDirectly != (found == LeakFindingKind.UdpCanLeaveDirect))
        {
            return leavesDirectly ? "UDP can leave directly, and that was not found" : "it was found that UDP can leave directly, and no rule that can be followed lets it";
        }

        if (found == LeakFindingKind.UdpPassesOverRules && !takenElsewhere)
        {
            return "it was found that a later rule takes UDP that passed over one, and none does";
        }

        if (outcome is LeakCheckNotTold && !list.Any(CannotBeFollowed))
        {
            return "it could not be told, and every rule can be followed";
        }

        // If a rule that passes UDP over is followed by a rule to DIRECT that is in force, before anything takes
        // every UDP connection, the check is never in order.
        for (var over = 0; over < list.Count; over++)
        {
            for (var direct = over + 1; direct < list.Count && list[over] == Kind.ExitWithoutUdp; direct++)
            {
                var reached = !list.Take(direct).Any(kind => kind is Kind.Refusal or Kind.FinalRefusal or Kind.FinalMatch or Kind.FinalDirect or Kind.FinalUnknown);
                if (reached && list[direct] is Kind.Direct or Kind.FinalDirect && outcome is LeakCheckInOrder)
                {
                    return $"it is in order, and the rule at index {direct} sends directly what passed over the rule at index {over}";
                }
            }
        }

        return null;
    }

    private static void Holds(IEnumerable<IReadOnlyList<Kind>> lists)
    {
        var wrong = lists
            .Select(list => (List: list, What: WhatDoesNotHold(list)))
            .Where(tried => tried.What is not null)
            .Select(tried => $"[{string.Join(", ", tried.List)}]: {tried.What}")
            .ToList();

        Assert.True(wrong.Count == 0, $"{wrong.Count} list(s) of rules, the first of them:\n{string.Join('\n', wrong.Take(12))}");
    }

    private static IEnumerable<IReadOnlyList<Kind>> EveryListUpTo(int length, IReadOnlyList<Kind> of)
    {
        IEnumerable<IReadOnlyList<Kind>> lists = [[]];
        for (var size = 1; size <= length; size++)
        {
            lists = [.. lists.SelectMany(list => of.Select(kind => (IReadOnlyList<Kind>)[.. list, kind]))];
            foreach (var list in lists)
            {
                yield return list;
            }
        }
    }

    private static IEnumerable<IReadOnlyList<Kind>> EveryOrderOf(IReadOnlyList<Kind> kinds)
    {
        if (kinds.Count <= 1)
        {
            yield return kinds;
            yield break;
        }

        for (var first = 0; first < kinds.Count; first++)
        {
            foreach (var rest in EveryOrderOf([.. kinds.Take(first), .. kinds.Skip(first + 1)]))
            {
                yield return [kinds[first], .. rest];
            }
        }
    }

    // SECURITY INVARIANT: the UDP check is held to the engine's own way with a connection, for every list of
    // rules up to four long: nothing is in order that lets UDP end another way than the rules say, and a leak
    // that is established is found.
    [Fact]
    public void For_every_list_of_up_to_four_rules_the_check_says_what_a_walk_of_each_connection_through_them_says()
    {
        var lists = EveryListUpTo(4, EveryKind).ToList();

        Assert.Equal(14 + (14 * 14) + (14 * 14 * 14) + (14 * 14 * 14 * 14), lists.Count);
        Holds(lists);
    }

    // The seven kinds of rule the check was found wrong on, each once, in every order: 5,040 lists.
    [Fact]
    public void In_every_order_of_the_seven_kinds_of_rule_the_check_says_what_a_walk_of_each_connection_says()
    {
        var orders = EveryOrderOf(TheSeven).ToList();

        Assert.Equal(5040, orders.Count);
        Holds(orders);
    }

    // SECURITY INVARIANT: what was not told is never in order, whatever the rest says.
    [Fact]
    public void For_every_list_of_up_to_three_rules_nothing_is_in_order_while_the_rules_the_proxies_or_the_mode_were_not_told()
    {
        foreach (var list in EveryListUpTo(3, EveryKind))
        {
            var told = Engine with { Rules = Rules([.. list.Select((kind, index) => Rule(index, kind))]) };
            RunningEngine[] untold =
            [
                told with { Proxies = NotSaid<RunningProxies>() },
                told with { Proxies = NotSaid<RunningProxies>(LeakNotToldReason.TooMuch) },
                told with { Rules = NotSaid<IReadOnlyList<RunningRule>>(LeakNotToldReason.NotUnderstood) },
                told with { Mode = NotSaid<RoutingMode>() },
                told with { Mode = Said(RoutingMode.Unknown) },
            ];

            Assert.All(untold, engine =>
            {
                Assert.IsType<LeakCheckNotTold>(LeakRules.Look(LeakCheck.Udp, engine, MachineIpv6.NoGlobalAddress));

                // That there is no final match at all is seen in the rules alone, and is still said.
                Assert.IsNotType<LeakCheckInOrder>(LeakRules.Look(LeakCheck.FinalMatch, engine, MachineIpv6.NoGlobalAddress));
            });
        }
    }

    // The walk above is only worth holding the check to if it says what is known of the engine.
    [Fact]
    public void The_walk_of_one_connection_says_what_is_known_of_a_few_lists()
    {
        Assert.Equal([(Ended.AsTheRulesSay, true)], Ways([Kind.FinalMatch]));
        Assert.Equal([(Ended.DirectAtTheEnd, true)], Ways([]));
        Assert.Contains((Ended.DirectAfterPassingOver, true), Ways([Kind.ExitWithoutUdp, Kind.Direct, Kind.Refusal]));
        Assert.Contains((Ended.TakenAfterPassingOver, true), Ways([Kind.ExitWithoutUdp, Kind.AnotherExit, Kind.Refusal]));
        Assert.DoesNotContain(Ways([Kind.ExitWithoutUdp, Kind.Refusal, Kind.Direct]), way => way.Ended != Ended.AsTheRulesSay);
        Assert.DoesNotContain(Ways([Kind.ExitWithoutUdp, Kind.SwitchedOffDirect, Kind.FinalRefusal]), way => way.Ended != Ended.AsTheRulesSay);
        Assert.Contains((Ended.DirectAfterPassingOver, false), Ways([Kind.ExitWithoutUdp, Kind.SubRules, Kind.Refusal]));
        Assert.Contains((Ended.DirectAtTheEnd, true), Ways([Kind.FinalPassesOn]));
        Assert.Contains((Ended.DirectAtTheEnd, false), Ways([Kind.FinalUnknown]));
        Assert.DoesNotContain(Ways([Kind.FinalUnknown]), way => way.Followed && way.Ended != Ended.AsTheRulesSay);
    }
}
