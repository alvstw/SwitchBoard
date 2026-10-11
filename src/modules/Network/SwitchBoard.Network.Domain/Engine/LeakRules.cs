using System.Globalization;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The leak audit's rules: what each check concludes from the engine as it is running now, and from whether
/// this Mac has a global IPv6 address. A pure function of those two values: no clock, no I/O, and the same
/// answer for the same input, so that an audit can be made again and explained.
/// </summary>
/// <remarks>
/// A check that was not told what it needs says so. It never concludes that something is in order from a value
/// it did not get, and it never fails: there is an outcome for every input.
/// </remarks>
public static class LeakRules
{
    /// <summary>How many names, rules, or values a sentence lists before it says how many more there are.</summary>
    public const int Listed = 5;

    /// <summary>Every check, in the order they are made and shown.</summary>
    public static IReadOnlyList<LeakCheck> Checks { get; } = Enum.GetValues<LeakCheck>();

    /// <summary>Makes the audit: one outcome for every check.</summary>
    public static LeakAudit Audit(RunningEngine engine, MachineIpv6 machine)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(machine);

        return new LeakAudit(engine.Version, [.. Checks.Select(check => Look(check, engine, machine))]);
    }

    /// <summary>What one check concludes.</summary>
    public static LeakCheckOutcome Look(LeakCheck check, RunningEngine engine, MachineIpv6 machine)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(machine);

        return check switch
        {
            LeakCheck.RoutingMode => RoutingModeIsRule(engine),
            LeakCheck.Tunnel => TunnelTakesTraffic(engine),
            LeakCheck.InboundPorts => InboundPortsAreThisMacsOnly(engine),
            LeakCheck.InboundServers => NoOtherServerRuns(engine),
            LeakCheck.Ipv6 => Ipv6GoesThroughTheTunnel(engine, machine),
            LeakCheck.Udp => UdpLeavesAsTheRulesSay(engine),
            LeakCheck.IcmpEcho => IcmpEchoStaysInTheTunnel(engine),
            LeakCheck.EmptyProxyGroups => EveryProxyGroupHasAMember(engine),
            LeakCheck.FinalMatch => AFinalMatchIsInForce(engine),
            LeakCheck.RulesInForce => EveryRuleIsInForce(engine),
            LeakCheck.LogLevel => LogLevelIsNotDebug(engine),
            LeakCheck.Listeners => OnlyInConfiguration(
                check,
                "Listeners and tunnels to fixed targets are in the engine's configuration only. Unless it says otherwise there, a listener accepts connections from every address, whatever is set for the inbound ports. The controller does not show them, and SwitchBoard never reads that file."),
            LeakCheck.Dns => OnlyInConfiguration(
                check,
                "Which resolvers the engine asks, from which address it asks them, and whether it answers DNS for other machines are in the engine's configuration only. The controller does not show them, and SwitchBoard never reads that file."),
            _ => throw new ArgumentOutOfRangeException(nameof(check), check, "No rule looks at this."),
        };
    }

    /// <summary>The check that finds a kind of finding.</summary>
    public static LeakCheck CheckOf(LeakFindingKind kind) => kind switch
    {
        LeakFindingKind.EverythingLeavesDirect or LeakFindingKind.RulesNotApplied => LeakCheck.RoutingMode,
        LeakFindingKind.TunnelOff or LeakFindingKind.TunnelRoutesOff => LeakCheck.Tunnel,
        LeakFindingKind.InboundOpen or LeakFindingKind.InboundOpenWithAuthentication => LeakCheck.InboundPorts,
        LeakFindingKind.InboundServerRunning => LeakCheck.InboundServers,
        LeakFindingKind.Ipv6AroundTunnel or LeakFindingKind.Ipv6NotCarried => LeakCheck.Ipv6,
        LeakFindingKind.UdpCanLeaveDirect or LeakFindingKind.UdpPassesOverRules => LeakCheck.Udp,
        LeakFindingKind.IcmpEchoLeavesDirect => LeakCheck.IcmpEcho,
        LeakFindingKind.EmptyProxyGroupInUse or LeakFindingKind.EmptyProxyGroup => LeakCheck.EmptyProxyGroups,
        LeakFindingKind.NoFinalMatch => LeakCheck.FinalMatch,
        LeakFindingKind.RuleSwitchedOff => LeakCheck.RulesInForce,
        LeakFindingKind.DebugLogLevel => LeakCheck.LogLevel,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "No check finds this."),
    };

    /// <summary>How much a kind of finding matters. A kind always matters the same amount.</summary>
    public static LeakSeverity SeverityOf(LeakFindingKind kind) => kind switch
    {
        LeakFindingKind.EverythingLeavesDirect
            or LeakFindingKind.RulesNotApplied
            or LeakFindingKind.TunnelOff
            or LeakFindingKind.TunnelRoutesOff
            or LeakFindingKind.InboundOpen
            or LeakFindingKind.Ipv6AroundTunnel
            or LeakFindingKind.UdpCanLeaveDirect
            or LeakFindingKind.IcmpEchoLeavesDirect
            or LeakFindingKind.EmptyProxyGroupInUse
            or LeakFindingKind.RuleSwitchedOff => LeakSeverity.Now,
        LeakFindingKind.InboundOpenWithAuthentication
            or LeakFindingKind.InboundServerRunning
            or LeakFindingKind.Ipv6NotCarried
            or LeakFindingKind.UdpPassesOverRules
            or LeakFindingKind.EmptyProxyGroup
            or LeakFindingKind.NoFinalMatch
            or LeakFindingKind.DebugLogLevel => LeakSeverity.WorthKnowing,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "This has no severity."),
    };

    /// <summary>What a kind of finding means for the person, in SwitchBoard's words.</summary>
    public static string Means(LeakFindingKind kind) => kind switch
    {
        LeakFindingKind.EverythingLeavesDirect =>
            "Every connection the engine takes leaves this Mac directly. No rule applies and no exit is used.",
        LeakFindingKind.RulesNotApplied =>
            "Every connection goes to the one proxy that the engine's global group has selected. No rule applies: what the rules would refuse is carried, and what they would send to an exit is not sent there.",
        LeakFindingKind.TunnelOff =>
            "This Mac's traffic does not enter the engine. Only a program that is told to use the proxy port hands its connections over; everything else leaves directly, outside every rule.",
        LeakFindingKind.TunnelRoutesOff =>
            "The tunnel exists, and nothing sends this Mac's traffic into it unless something else sets the routes. Traffic leaves directly, outside every rule.",
        LeakFindingKind.InboundOpen =>
            "A machine that can reach this Mac on the network, and that the engine's own filter of sources lets in, can send its traffic through the engine and out by its exits. Nothing is known to ask it for a user name and password.",
        LeakFindingKind.InboundOpenWithAuthentication =>
            "Other machines on the network can reach the engine's inbound ports. A user name and password are all that keeps them from sending their traffic through the engine.",
        LeakFindingKind.InboundServerRunning =>
            "The engine accepts connections of that protocol besides its inbound ports. Where the server listens is not read, because the engine's answer holds the server's keys in the same value.",
        LeakFindingKind.Ipv6AroundTunnel =>
            "Connections over IPv6 leave this Mac directly, around the tunnel and outside every rule.",
        LeakFindingKind.Ipv6NotCarried =>
            "Nothing leaves over IPv6 while this Mac has no global IPv6 address. Where it has one, connections over IPv6 leave directly, around the tunnel and outside every rule.",
        LeakFindingKind.UdpCanLeaveDirect =>
            "The engine passes over a rule whose proxy carries no UDP and goes on to the next, and what no rule takes it sends directly. UDP that the rules send to an exit, QUIC among it, can leave this Mac directly. A rule that refuses UDP stops that when it stands before the final match and before every rule that sends directly.",
        LeakFindingKind.UdpPassesOverRules =>
            "The engine passes over a rule whose proxy carries no UDP and goes on to the next. UDP that those rules name does not leave the way they say: it goes where a later rule sends it.",
        LeakFindingKind.IcmpEchoLeavesDirect =>
            "A ping to an address leaves this Mac directly, from its own address, outside every rule and every exit.",
        LeakFindingKind.EmptyProxyGroupInUse =>
            "The engine sends directly what is routed to a proxy group that has no member. A rule in force sends traffic there now.",
        LeakFindingKind.EmptyProxyGroup =>
            "The engine sends directly what is routed to a proxy group that has no member. No rule in force is seen to send traffic there now.",
        LeakFindingKind.NoFinalMatch =>
            "What no rule matches is sent directly by the engine, without a rule that says so.",
        LeakFindingKind.RuleSwitchedOff =>
            "The engine passes over a rule that is switched off. What that rule would refuse, or send to an exit, goes where a later rule sends it. A rule is switched off through the controller while the engine runs, and SwitchBoard makes no such call.",
        LeakFindingKind.DebugLogLevel =>
            "An engine that starts at this level answers a debug route on its controller, without the controller's secret, to whatever can reach the controller. Its log then records every connection.",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "This has no sentence."),
    };

    // ---- the checks ------------------------------------------------------------------------------------------

    private static LeakCheckOutcome RoutingModeIsRule(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.RoutingMode;
        if (!engine.Mode.TryGet(out var mode))
        {
            return NotTold(check, engine.Mode, "its routing mode");
        }

        return mode switch
        {
            RoutingMode.Rule => InOrder(check, "The routing mode is Rule: each connection is matched against the rules.", engine.Mode.EngineSays),
            RoutingMode.Global => Found(LeakFindingKind.RulesNotApplied, "The routing mode is Global.", engine.Mode.EngineSays),
            RoutingMode.Direct => Found(LeakFindingKind.EverythingLeavesDirect, "The routing mode is Direct.", engine.Mode.EngineSays),
            _ => UnknownRoutingMode(check, engine),
        };
    }

    private static LeakCheckOutcome TunnelTakesTraffic(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.Tunnel;
        var tunnel = engine.Tunnel;
        if (!tunnel.Enabled.TryGet(out var enabled))
        {
            return NotTold(check, tunnel.Enabled, "whether its tunnel is on");
        }

        if (!enabled)
        {
            return Found(LeakFindingKind.TunnelOff, "The tunnel is off.", tunnel.Enabled.EngineSays);
        }

        if (!tunnel.SetsRoutes.TryGet(out var setsRoutes))
        {
            return NotTold(check, tunnel.SetsRoutes, "whether it sets this Mac's routes to its tunnel");
        }

        var says = Says(tunnel.Enabled.EngineSays, tunnel.SetsRoutes.EngineSays);
        return setsRoutes
            ? InOrder(check, "The tunnel is on, and the engine sets this Mac's routes to it.", says)
            : Found(LeakFindingKind.TunnelRoutesOff, "The tunnel is on, and the engine does not set this Mac's routes to it.", says);
    }

    private static LeakCheckOutcome InboundPortsAreThisMacsOnly(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.InboundPorts;
        var inbound = engine.Inbound;
        if (!inbound.OpenPorts.TryGet(out var ports))
        {
            return NotTold(check, inbound.OpenPorts, "which inbound ports are open");
        }

        if (ports.Count == 0)
        {
            return InOrder(check, "No inbound port is open.", inbound.OpenPorts.EngineSays);
        }

        if (!inbound.OtherMachinesMayConnect.TryGet(out var otherMachines))
        {
            return NotTold(check, inbound.OtherMachinesMayConnect, "whether its inbound ports accept connections from other machines");
        }

        var open = ports.Count == 1
            ? $"Inbound port {Number(ports[0])} accepts connections"
            : $"Inbound ports {Listing([.. ports.Select(Number)])} accept connections";
        var says = Says(inbound.OpenPorts.EngineSays, inbound.OtherMachinesMayConnect.EngineSays);
        if (!otherMachines)
        {
            return InOrder(check, $"{open} from this Mac only.", says);
        }

        says = Says(says, inbound.EveryOtherMachineAuthenticates.EngineSays);
        if (!inbound.EveryOtherMachineAuthenticates.TryGet(out var authenticates))
        {
            // That other machines may connect is known, and is said. What is not known is not made up.
            return Found(LeakFindingKind.InboundOpen, $"{open} from other machines. Whether a user name and password are asked of them could not be told.", says);
        }

        return authenticates
            ? Found(LeakFindingKind.InboundOpenWithAuthentication, $"{open} from other machines, and a user name and password are asked of each.", says)
            : Found(LeakFindingKind.InboundOpen, $"{open} from other machines, and a user name and password are not asked of every one of them.", says);
    }

    private static LeakCheckOutcome NoOtherServerRuns(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.InboundServers;
        var servers = engine.Inbound.OtherServers;
        if (!servers.TryGet(out var protocols))
        {
            return NotTold(check, servers, "whether it runs a server of its own for another protocol");
        }

        return protocols.Count == 0
            ? InOrder(check, "The engine runs no server of its own for another protocol.", servers.EngineSays)
            : Found(LeakFindingKind.InboundServerRunning, $"The engine runs a server of its own for {Listing(protocols)}.", servers.EngineSays);
    }

    private static LeakCheckOutcome Ipv6GoesThroughTheTunnel(RunningEngine engine, MachineIpv6 machine)
    {
        const LeakCheck check = LeakCheck.Ipv6;
        if (UnlessTheTunnelTakesTraffic(engine, check) is { } unless)
        {
            return unless;
        }

        // What decides is whether the tunnel has an IPv6 address of its own: with one, this Mac's IPv6 traffic is
        // routed into it, and without one it goes around. The engine gives its tunnel one only while its own
        // IPv6 is on, and only if this Mac had a global IPv6 address as the engine read its configuration. So
        // where the tunnel's address was not told, an engine whose IPv6 is off still says enough.
        var ipv6 = engine.Ipv6;
        var address = engine.Tunnel.HasIpv6Address;
        var says = Says(ipv6.EngineSays, address.EngineSays);
        if (address.Is(true))
        {
            return InOrder(check, "The tunnel has an IPv6 address of its own, so this Mac's IPv6 traffic enters the engine.", says);
        }

        if (!address.IsTold && !ipv6.Is(false))
        {
            return ipv6.IsTold
                ? NotTold(check, address, "whether its tunnel has an IPv6 address")
                : NotTold(check, ipv6, "whether its IPv6 is on");
        }

        var why = ipv6.Is(false)
            ? "the engine's IPv6 is off"
            : "it has no IPv6 address of its own, which the engine gives it only when this Mac has a global IPv6 address as the engine starts";

        return machine.HasGlobalAddress switch
        {
            true => Found(
                LeakFindingKind.Ipv6AroundTunnel,
                $"The tunnel carries no IPv6: {why}. This Mac has a global IPv6 address{(machine.Interface is { Length: > 0 } name ? $" on {name}" : string.Empty)}.",
                says),
            false => Found(LeakFindingKind.Ipv6NotCarried, $"The tunnel carries no IPv6: {why}. This Mac has no global IPv6 address now.", says),
            null => Found(LeakFindingKind.Ipv6NotCarried, $"The tunnel carries no IPv6: {why}. Whether this Mac has a global IPv6 address now could not be read.", says),
        };
    }

    private static LeakCheckOutcome UdpLeavesAsTheRulesSay(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.Udp;
        if (UnlessRulesApply(engine, check) is { } unless)
        {
            return unless;
        }

        if (!engine.Rules.TryGet(out var rules))
        {
            return NotTold(check, engine.Rules, "its rules");
        }

        if (!engine.Proxies.TryGet(out var proxies))
        {
            return NotTold(check, engine.Proxies, "its proxies");
        }

        // The engine's own way with a UDP connection, rule by rule. A rule that is switched off does not match.
        // A rule whose proxy passes on, or carries no UDP now, is passed over, and the engine goes on to the
        // next. The first rule left that matches takes the connection, and the rules after it are not reached.
        // What no rule takes is sent directly.
        //
        // SECURITY INVARIANT: UDP is in order only when every connection ends where a rule says. What passed over
        // a rule, or may have, and is then taken by a later rule anywhere but to a refusal, did not; neither did
        // what a rule that cannot be followed may have taken. A rule that refuses at the end does not undo either.
        var ends = proxies.Ends();
        var passedOver = new List<RunningRule>();
        RunningRule? unclear = null;
        RunningRule? notFollowed = null;
        RunningRule? thenDirect = null;
        RunningRule? thenTaken = null;
        RunningRule? takesTheRest = null;
        RunningRule? mayTakeTheRest = null;
        foreach (var rule in rules)
        {
            if (rule.SwitchedOff || rule.Reach == RuleReach.NoUdp)
            {
                continue;
            }

            // What the engine goes by is its own word on UDP for the proxy the rule names, a group's word being
            // that of the member it uses. Where that proxy can end is followed as well, to know a refusal, a
            // direct connection, and a proxy that passes on. A group that spreads connections over its members
            // ends wherever any of them does.
            var matchesEveryUdp = rule.Reach is RuleReach.AllUdp or RuleReach.Everything;
            var named = proxies.Find(rule.Target);
            var end = ends.Of(rule.Target);
            if (named?.CarriesUdp is not { } carriesUdp || named.Kind == ProxyKind.Unknown || end.HasFlag(ProxyEnds.NotFollowed))
            {
                // Sub-rules, a proxy the engine does not list, a kind of proxy SwitchBoard does not know, or no
                // word on UDP. After a rule like that which matches every UDP connection nothing further can be
                // said. Any other may have been passed over, and may take what passed over a rule before it.
                if (matchesEveryUdp)
                {
                    mayTakeTheRest = rule;
                    break;
                }

                if (passedOver.Count > 0 || unclear is not null)
                {
                    notFollowed ??= rule;
                }

                unclear ??= rule;
                continue;
            }

            if (end == ProxyEnds.PassedOn)
            {
                continue;
            }

            if (!carriesUdp)
            {
                passedOver.Add(rule);
                continue;
            }

            // The rule takes UDP. To anywhere but a refusal, it takes what passed over a rule before it another
            // way than that rule says.
            if (!Refuses(end))
            {
                if (passedOver.Count > 0 && end.HasFlag(ProxyEnds.Directly))
                {
                    thenDirect ??= rule;
                }
                else if (passedOver.Count > 0)
                {
                    thenTaken ??= rule;
                }

                if (unclear is not null)
                {
                    notFollowed ??= unclear;
                }
            }

            // A group that passes some of its connections on does not take the rest.
            if (matchesEveryUdp && !end.HasFlag(ProxyEnds.PassedOn))
            {
                takesTheRest = rule;
                break;
            }
        }

        var says = passedOver.Count == 0 ? engine.Rules.EngineSays : Says(passedOver, proxies);
        string Over() => passedOver.Count == 1
            ? $"UDP passes over the rule at index {passedOver[0].Index}, whose proxy carries no UDP now"
            : $"UDP passes over {passedOver.Count} rules whose proxies carry no UDP now, at indexes {Listing([.. passedOver.Select(rule => Number(rule.Index))])}";

        // SECURITY INVARIANT: a leak that is established is said, whatever comes after it. A later rule that
        // refuses does not take back what already left, and one that cannot be followed does not make it unknown.
        if (thenDirect is not null)
        {
            return Found(LeakFindingKind.UdpCanLeaveDirect, $"{Over()}, and the rule at index {thenDirect.Index} then sends it directly.", says);
        }

        if (mayTakeTheRest is not null)
        {
            return CannotFollow(check, mayTakeTheRest);
        }

        if (takesTheRest is null)
        {
            var finalMatch = rules.LastOrDefault(rule => !rule.SwitchedOff && rule.Reach == RuleReach.Everything);
            var why = finalMatch is null
                ? "no final match is in force"
                : passedOver.Contains(finalMatch)
                    ? $"the final match, the rule at index {finalMatch.Index}, names a proxy that carries no UDP now"
                    : $"the final match, the rule at index {finalMatch.Index}, passes it on";
            return Found(LeakFindingKind.UdpCanLeaveDirect, $"No rule in force takes the UDP that reaches the end of the rules: {why}. The engine sends it directly.", says);
        }

        if (thenTaken is not null)
        {
            return Found(LeakFindingKind.UdpPassesOverRules, $"{Over()}, and a later rule takes it.", says);
        }

        if (notFollowed is not null)
        {
            return CannotFollow(check, notFollowed);
        }

        // What is left is in order. Everything that passed over a rule, or may have, reached a rule that refuses
        // it, or nothing passed over a rule at all.
        return Refuses(ends.Of(takesTheRest.Target))
            ? InOrder(check, $"The rule at index {takesTheRest.Index} refuses the UDP that no earlier rule takes.", takesTheRest.EngineSays)
            : InOrder(
                check,
                $"Every proxy that a rule in force names carries UDP now, and the rule at index {takesTheRest.Index} takes the UDP that no earlier rule matched.",
                takesTheRest.EngineSays);
    }

    private static LeakCheckOutcome IcmpEchoStaysInTheTunnel(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.IcmpEcho;
        if (UnlessTheTunnelTakesTraffic(engine, check) is { } unless)
        {
            return unless;
        }

        var forwards = engine.Tunnel.ForwardsIcmpEcho;
        if (!forwards.TryGet(out var sendsOn))
        {
            return NotTold(check, forwards, "whether its tunnel forwards ICMP echo");
        }

        return sendsOn
            ? Found(LeakFindingKind.IcmpEchoLeavesDirect, "The tunnel forwards ICMP echo.", forwards.EngineSays)
            : InOrder(check, "The tunnel answers ICMP echo itself and forwards none.", forwards.EngineSays);
    }

    private static LeakCheckOutcome EveryProxyGroupHasAMember(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.EmptyProxyGroups;
        if (!engine.Proxies.TryGet(out var proxies))
        {
            return NotTold(check, engine.Proxies, "its proxies");
        }

        // A group is empty when it lists no member, or lists nothing but what the engine itself puts in a
        // group that has none.
        var groups = proxies.Groups.ToList();
        var empty = groups
            .Where(group => group.Members.All(member => proxies.Find(member)?.Kind == ProxyKind.EmptyGroupStandIn))
            .ToList();
        if (empty.Count == 0)
        {
            return InOrder(
                check,
                groups.Count switch
                {
                    0 => "The engine has no proxy group.",
                    1 => "The engine's one proxy group has a member.",
                    _ => $"Each of the {groups.Count} proxy groups has a member.",
                },
                engine.Proxies.EngineSays);
        }

        var has = empty.Count == 1
            ? $"Proxy group {Quoted(empty[0].Name)} has no member."
            : $"Proxy groups {Listing([.. empty.Select(group => Quoted(group.Name))])} have no member.";
        var says = Says([.. empty.Take(Listed).Select(group => group.EngineSays)]);

        // Whether traffic is sent there now is known only while the rules apply and could be read.
        if (!engine.Mode.Is(RoutingMode.Rule) || !engine.Rules.TryGet(out var rules))
        {
            return Found(LeakFindingKind.EmptyProxyGroup, $"{has} Whether a rule sends traffic there could not be told.", says);
        }

        var routedTo = rules
            .Where(rule => !rule.SwitchedOff && rule.Target is not null)
            .Select(rule => rule.Target!)
            .Distinct()
            .SelectMany(proxies.Chain)
            .Select(proxy => proxy.Name)
            .ToHashSet();
        return empty.Any(group => routedTo.Contains(group.Name))
            ? Found(LeakFindingKind.EmptyProxyGroupInUse, has, says)
            : Found(LeakFindingKind.EmptyProxyGroup, has, says);
    }

    private static LeakCheckOutcome AFinalMatchIsInForce(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.FinalMatch;
        if (UnlessRulesApply(engine, check) is { } unless)
        {
            return unless;
        }

        if (!engine.Rules.TryGet(out var rules))
        {
            return NotTold(check, engine.Rules, "its rules");
        }

        // That there is no final match, or that the one there is has been switched off, is seen in the rules alone.
        var inForce = rules.Where(rule => !rule.SwitchedOff && rule.Reach == RuleReach.Everything).ToList();
        if (inForce.Count == 0)
        {
            return rules.FirstOrDefault(rule => rule.Reach == RuleReach.Everything) is { } switchedOff
                ? Found(LeakFindingKind.NoFinalMatch, $"The final match, the rule at index {switchedOff.Index}, is switched off.", switchedOff.EngineSays)
                : Found(LeakFindingKind.NoFinalMatch, "The rules have no final match.", engine.Rules.EngineSays);
        }

        // SECURITY INVARIANT: a rule that matches everything is the final match only when the engine hands it
        // what is left. The engine passes over a rule whose proxy it does not list, or whose proxy passes on,
        // for every connection, and sends directly what no rule took. So the rule's presence says nothing: where
        // its proxy leads has to be known, and without the proxies it is not.
        if (!engine.Proxies.TryGet(out var proxies))
        {
            return NotTold(check, engine.Proxies, "its proxies");
        }

        // The engine goes on past a final match that takes nothing, so one after it is reached. The first that
        // takes what is left is the final match. Where none does, the first of them is shown.
        var ends = proxies.Ends();
        var first = WhatAFinalMatchTakes(inForce[0], proxies, ends);
        return first is not LeakFinding
            ? first
            : inForce.Skip(1).Select(rule => WhatAFinalMatchTakes(rule, proxies, ends)).FirstOrDefault(outcome => outcome is not LeakFinding) ?? first;
    }

    /// <summary>
    /// What one rule that matches everything, and is in force, does with what is left: it takes it, which is in
    /// order; it takes nothing or not all of it, which is the finding; or where its proxy leads is not known.
    /// </summary>
    private static LeakCheckOutcome WhatAFinalMatchTakes(RunningRule rule, RunningProxies proxies, ProxyEndings ends)
    {
        const LeakCheck check = LeakCheck.FinalMatch;
        if (proxies.Find(rule.Target) is not { } named)
        {
            return Found(
                LeakFindingKind.NoFinalMatch,
                $"The final match, the rule at index {rule.Index}, names a proxy the engine does not list, so the engine goes on past it.",
                rule.EngineSays);
        }

        var says = Says(rule.EngineSays, named.EngineSays);
        var end = ends.Of(named.Name);
        if (named.Kind == ProxyKind.Unknown || end.HasFlag(ProxyEnds.NotFollowed))
        {
            return new LeakCheckNotTold(
                check,
                LeakNotToldReason.NotUnderstood,
                $"Whether the rule at index {rule.Index} takes what no other rule matched could not be told: its proxy is of a kind SwitchBoard does not know, or leads to one, or to nothing the engine lists.",
                says);
        }

        if (end == ProxyEnds.PassedOn)
        {
            return Found(LeakFindingKind.NoFinalMatch, $"The final match, the rule at index {rule.Index}, names a proxy that passes on, so the engine goes on past it.", says);
        }

        return end.HasFlag(ProxyEnds.PassedOn)
            ? Found(
                LeakFindingKind.NoFinalMatch,
                $"The final match, the rule at index {rule.Index}, names a group that passes some of its connections on, so the engine goes on past it with those.",
                says)
            : InOrder(check, $"The rule at index {rule.Index} is the final match: it takes what no other rule matched.", rule.EngineSays);
    }

    private static LeakCheckOutcome EveryRuleIsInForce(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.RulesInForce;
        if (UnlessRulesApply(engine, check) is { } unless)
        {
            return unless;
        }

        if (!engine.Rules.TryGet(out var rules))
        {
            return NotTold(check, engine.Rules, "its rules");
        }

        var off = rules.Where(rule => rule.SwitchedOff).ToList();
        if (off.Count == 0)
        {
            var inForce = rules.Count switch
            {
                0 => "The engine has no rule.",
                1 => "The engine's one rule is in force.",
                _ => $"Every one of the {rules.Count} rules is in force.",
            };
            return InOrder(check, inForce, engine.Rules.EngineSays);
        }

        var seen = off.Count == 1
            ? $"The rule at index {off[0].Index} is switched off."
            : $"{off.Count} of the {rules.Count} rules are switched off, at indexes {Listing([.. off.Select(rule => Number(rule.Index))])}.";
        return Found(LeakFindingKind.RuleSwitchedOff, seen, Says([.. off.Take(Listed).Select(rule => rule.EngineSays)]));
    }

    private static LeakCheckOutcome LogLevelIsNotDebug(RunningEngine engine)
    {
        const LeakCheck check = LeakCheck.LogLevel;
        if (!engine.DebugLogLevel.TryGet(out var debug))
        {
            return NotTold(check, engine.DebugLogLevel, "its log level");
        }

        return debug
            ? Found(LeakFindingKind.DebugLogLevel, "The engine's log level is debug.", engine.DebugLogLevel.EngineSays)
            : InOrder(check, "The engine's log level is not debug.", engine.DebugLogLevel.EngineSays);
    }

    // ---- what a check needs before it can say anything ------------------------------------------------------

    /// <summary>What is said of the tunnel's traffic has nothing to be said of while the tunnel takes none.</summary>
    private static LeakCheckNotTold? UnlessTheTunnelTakesTraffic(RunningEngine engine, LeakCheck check)
    {
        var tunnel = engine.Tunnel;
        if (!tunnel.Enabled.TryGet(out var enabled))
        {
            return NotTold(check, tunnel.Enabled, "whether its tunnel is on");
        }

        if (!enabled)
        {
            return new LeakCheckNotTold(check, LeakNotToldReason.DoesNotApply, "The tunnel is off and carries nothing.", tunnel.Enabled.EngineSays);
        }

        if (!tunnel.SetsRoutes.TryGet(out var setsRoutes))
        {
            return NotTold(check, tunnel.SetsRoutes, "whether it sets this Mac's routes to its tunnel");
        }

        return setsRoutes
            ? null
            : new LeakCheckNotTold(check, LeakNotToldReason.DoesNotApply, "The engine does not set this Mac's routes to its tunnel, so the tunnel carries nothing by itself.", tunnel.SetsRoutes.EngineSays);
    }

    /// <summary>What is said of the rules has nothing to be said of while no rule applies.</summary>
    private static LeakCheckNotTold? UnlessRulesApply(RunningEngine engine, LeakCheck check)
    {
        if (!engine.Mode.TryGet(out var mode))
        {
            return NotTold(check, engine.Mode, "its routing mode");
        }

        return mode switch
        {
            RoutingMode.Rule => null,
            RoutingMode.Global or RoutingMode.Direct =>
                new LeakCheckNotTold(check, LeakNotToldReason.DoesNotApply, $"No rule applies while the routing mode is {mode}.", engine.Mode.EngineSays),
            _ => UnknownRoutingMode(check, engine),
        };
    }

    private static LeakCheckNotTold UnknownRoutingMode(LeakCheck check, RunningEngine engine) =>
        new(check, LeakNotToldReason.NotUnderstood, "The engine names a routing mode that SwitchBoard does not know.", engine.Mode.EngineSays);

    private static LeakCheckNotTold CannotFollow(LeakCheck check, RunningRule rule) => new(
        check,
        LeakNotToldReason.NotUnderstood,
        rule.Reach == RuleReach.ThroughSubRules
            ? $"The rule at index {rule.Index} hands over to a set of sub-rules, and the engine's answer does not list the proxies those name."
            : $"Whether the engine takes UDP by the rule at index {rule.Index} could not be told: its proxy is one the engine does not list, is of a kind SwitchBoard does not know, or the engine did not say whether it carries UDP.",
        rule.EngineSays);

    private static LeakCheckNotTold OnlyInConfiguration(LeakCheck check, string because) =>
        new(check, LeakNotToldReason.OnlyInConfiguration, because, EngineWords.None);

    // ---- the three ways a check ends ------------------------------------------------------------------------

    private static LeakFinding Found(LeakFindingKind kind, string seen, EngineWords engineSays) =>
        new(CheckOf(kind), kind, SeverityOf(kind), seen, engineSays, Means(kind));

    private static LeakCheckInOrder InOrder(LeakCheck check, string seen, EngineWords engineSays) => new(check, seen, engineSays);

    private static LeakCheckNotTold NotTold<T>(LeakCheck check, Told<T> untold, string what)
    {
        var why = untold.Why ?? LeakNotToldReason.NotAnswered;
        var because = why switch
        {
            LeakNotToldReason.NotUnderstood => $"What the engine answered about {what} is not something SwitchBoard understands.",
            LeakNotToldReason.TooMuch => $"The engine's answer about {what} holds more than SwitchBoard reads.",
            LeakNotToldReason.EngineNotVerified => $"The engine's answer about {what} leaves something out. What that means is verified for other versions of the engine than this one.",
            _ => $"The engine's answer does not hold {what}.",
        };

        return new LeakCheckNotTold(check, why, because, untold.EngineSays);
    }

    // ---- words ----------------------------------------------------------------------------------------------

    /// <summary>Whether everything a proxy takes is refused. What it passes on, it does not take.</summary>
    private static bool Refuses(ProxyEnds end) => (end & ~ProxyEnds.PassedOn) == ProxyEnds.Refused;

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    // SECURITY INVARIANT: a proxy's name is the engine's text. In a sentence of SwitchBoard's own it is shown as
    // text on one line, like every other value of the engine's that reaches an answer.
    private static string Quoted(ProxyName name) => $"'{EngineText.OnOneLine(name.Value, ProxyNameConsts.MaxLength)}'";

    /// <summary>"a", "a and b", "a, b and c", and beyond <see cref="Listed"/>, how many more.</summary>
    private static string Listing(IReadOnlyList<string> items)
    {
        if (items.Count > Listed)
        {
            return $"{string.Join(", ", items.Take(Listed))} and {Number(items.Count - Listed)} more";
        }

        return items.Count <= 1 ? string.Concat(items) : $"{string.Join(", ", items.Take(items.Count - 1))} and {items[^1]}";
    }

    /// <summary>The engine's own values behind one outcome, each as the adapter wrote it, in both tellings.</summary>
    private static EngineWords Says(params EngineWords[] parts) => EngineWords.Of(
        Joined(parts.Select(part => part.InDetail)),
        Joined(parts.Select(part => part.Plainly)));

    private static string Joined(IEnumerable<string> parts) => string.Join("; ", parts.Where(part => part.Length > 0).Distinct(StringComparer.Ordinal));

    /// <summary>The rules that are passed over, and the proxies they name, in the engine's words.</summary>
    private static EngineWords Says(List<RunningRule> passedOver, RunningProxies proxies)
    {
        var rules = passedOver.Take(Listed).ToList();
        var named = rules.Select(rule => proxies.Find(rule.Target)).OfType<RunningProxy>().Select(proxy => proxy.EngineSays);
        return Says([.. rules.Select(rule => rule.EngineSays), .. named]);
    }
}
