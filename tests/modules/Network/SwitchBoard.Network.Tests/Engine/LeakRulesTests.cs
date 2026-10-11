using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using static SwitchBoard.Network.Tests.Engine.Running;

namespace SwitchBoard.Network.Tests.Engine;

/// <summary>
/// The leak audit's rules, check by check, and then what holds of every audit: each check ends in exactly one
/// way, and what was not told is never in order.
/// </summary>
public sealed class LeakRulesTests
{
    private const RuleReach Some = RuleReach.SomeConnections;
    private const RuleReach AllUdp = RuleReach.AllUdp;
    private const RuleReach TcpOnly = RuleReach.NoUdp;
    private const RuleReach Final = RuleReach.Everything;

    private static readonly MachineIpv6 NoIpv6 = MachineIpv6.NoGlobalAddress;

    private static LeakCheckOutcome Look(LeakCheck check, RunningEngine engine, MachineIpv6? machine = null) =>
        LeakRules.Look(check, engine, machine ?? NoIpv6);

    private static LeakFinding Finding(LeakCheck check, RunningEngine engine, MachineIpv6? machine = null) =>
        Assert.IsType<LeakFinding>(Look(check, engine, machine));

    private static LeakCheckInOrder InOrder(LeakCheck check, RunningEngine engine, MachineIpv6? machine = null) =>
        Assert.IsType<LeakCheckInOrder>(Look(check, engine, machine));

    private static LeakCheckNotTold NotTold(LeakCheck check, RunningEngine engine, MachineIpv6? machine = null) =>
        Assert.IsType<LeakCheckNotTold>(Look(check, engine, machine));

    /// <summary>Two exits, one of which carries no UDP, behind the groups a test names.</summary>
    private static RunningEngine WithExits(params RunningProxy[] groups) =>
        Good.WithProxies([Direct, Refusal, PassesOn, Exit("tokyo"), Exit("slow", udp: false), .. groups]);

    // ---- the audit as a whole --------------------------------------------------------------------------------

    [Fact]
    public void An_engine_in_order_has_no_finding_and_still_says_what_it_cannot_tell()
    {
        var audit = LeakRules.Audit(Good, NoIpv6);

        Assert.Empty(audit.Findings);
        Assert.Equal(
            [
                LeakCheck.RoutingMode, LeakCheck.Tunnel, LeakCheck.InboundPorts, LeakCheck.InboundServers, LeakCheck.Ipv6, LeakCheck.Udp,
                LeakCheck.IcmpEcho, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch, LeakCheck.RulesInForce, LeakCheck.LogLevel,
            ],
            audit.InOrder.Select(inOrder => inOrder.Check));

        // What only the configuration shows is said every time: an audit never looks like it saw everything.
        Assert.Equal([LeakCheck.Listeners, LeakCheck.Dns], audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(audit.CannotBeTold, notTold => Assert.Equal(LeakNotToldReason.OnlyInConfiguration, notTold.Reason));
        Assert.All(audit.CannotBeTold, notTold => Assert.Contains("never reads that file", notTold.Because, StringComparison.Ordinal));
        Assert.Equal("1.19.31", audit.EngineVersion);
    }

    // SECURITY INVARIANT: what could not be read is "cannot be told", for every check, and never "in order".
    [Theory]
    [InlineData(LeakNotToldReason.NotAnswered)]
    [InlineData(LeakNotToldReason.NotUnderstood)]
    [InlineData(LeakNotToldReason.TooMuch)]
    [InlineData(LeakNotToldReason.EngineNotVerified)]
    public void An_engine_that_told_nothing_leaves_nothing_in_order_and_nothing_found(LeakNotToldReason why)
    {
        var audit = LeakRules.Audit(Silent(why), MachineIpv6.NotRead);

        Assert.Empty(audit.InOrder);
        Assert.Empty(audit.Findings);
        Assert.Equal(LeakRules.Checks, audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(
            audit.CannotBeTold.Where(notTold => notTold.Reason != LeakNotToldReason.OnlyInConfiguration),
            notTold => Assert.Equal(why, notTold.Reason));
        Assert.All(audit.CannotBeTold, notTold => Assert.False(string.IsNullOrWhiteSpace(notTold.Because)));
    }

    /// <summary>
    /// Every part of a reading taken away by itself, from an engine in order and from one full of findings, each
    /// with the checks that cannot be in order without it in either engine.
    /// </summary>
    public static TheoryData<string, Func<RunningEngine, RunningEngine>, LeakCheck[]> OneThingNotTold => new()
    {
        { "mode", engine => engine with { Mode = NotSaid<RoutingMode>() }, [LeakCheck.RoutingMode, LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce] },
        { "tunnel on", engine => engine with { Tunnel = engine.Tunnel with { Enabled = NotSaid<bool>() } }, [LeakCheck.Tunnel, LeakCheck.Ipv6, LeakCheck.IcmpEcho] },
        { "tunnel routes", engine => engine with { Tunnel = engine.Tunnel with { SetsRoutes = NotSaid<bool>() } }, [LeakCheck.Tunnel, LeakCheck.Ipv6, LeakCheck.IcmpEcho] },
        { "tunnel IPv6 address", engine => engine with { Tunnel = engine.Tunnel with { HasIpv6Address = NotSaid<bool>() } }, [LeakCheck.Ipv6] },
        { "ICMP echo", engine => engine with { Tunnel = engine.Tunnel with { ForwardsIcmpEcho = NotSaid<bool>() } }, [LeakCheck.IcmpEcho] },
        { "open ports", engine => engine with { Inbound = engine.Inbound with { OpenPorts = NotSaid<IReadOnlyList<int>>() } }, [LeakCheck.InboundPorts] },
        { "other machines", engine => engine with { Inbound = engine.Inbound with { OtherMachinesMayConnect = NotSaid<bool>() } }, [LeakCheck.InboundPorts] },

        // Whether a password is asked matters only where other machines may connect, and then it is a finding.
        { "authentication", engine => engine with { Inbound = engine.Inbound with { EveryOtherMachineAuthenticates = NotSaid<bool>() } }, [] },
        { "other servers", engine => engine with { Inbound = engine.Inbound with { OtherServers = NotSaid<IReadOnlyList<string>>() } }, [LeakCheck.InboundServers] },

        // A tunnel that has an IPv6 address carries IPv6 whatever the engine's own IPv6 says.
        { "IPv6", engine => engine with { Ipv6 = NotSaid<bool>() }, [] },
        { "log level", engine => engine with { DebugLogLevel = NotSaid<bool>() }, [LeakCheck.LogLevel] },
        { "rules", engine => engine with { Rules = NotSaid<IReadOnlyList<RunningRule>>() }, [LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce] },
        { "proxies", engine => engine with { Proxies = NotSaid<RunningProxies>() }, [LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch] },
    };

    // SECURITY INVARIANT: a check that needs what was not told is never in order, in an engine in order or in
    // one full of findings, whatever this Mac has.
    [Theory]
    [MemberData(nameof(OneThingNotTold))]
    public void Every_check_ends_in_exactly_one_way_whatever_was_not_told(string what, Func<RunningEngine, RunningEngine> without, LeakCheck[] needIt)
    {
        foreach (var engine in new[] { Good, Leaky })
        {
            foreach (var machine in new[] { MachineIpv6.NotRead, MachineIpv6.NoGlobalAddress, MachineIpv6.GlobalAddressOn("en0") })
            {
                var audit = LeakRules.Audit(without(engine), machine);

                Assert.True(LeakRules.Checks.SequenceEqual(audit.Outcomes.Select(outcome => outcome.Check)), $"Without {what}, a check is missing or said twice.");
                Assert.All(audit.Findings, finding => Assert.Equal(finding.Check, LeakRules.CheckOf(finding.Kind)));
                Assert.True(
                    !audit.InOrder.Any(inOrder => needIt.Contains(inOrder.Check)),
                    $"Without {what}, a check that needs it is in order: {string.Join(", ", audit.InOrder.Select(inOrder => inOrder.Check).Intersect(needIt))}.");

                // What was taken away put nothing in order that was not in order with it.
                var withIt = LeakRules.Audit(engine, machine).InOrder.Select(inOrder => inOrder.Check).ToList();
                Assert.True(
                    !audit.InOrder.Select(inOrder => inOrder.Check).Except(withIt).Any(),
                    $"Without {what}, a check is in order that was not in order with it.");
            }
        }
    }

    // Taking one thing away never turns a finding into "in order": it stays found, or it cannot be told.
    [Theory]
    [MemberData(nameof(OneThingNotTold))]
    public void Not_being_told_never_puts_in_order_what_was_a_finding(string what, Func<RunningEngine, RunningEngine> without, LeakCheck[] needIt)
    {
        var machine = MachineIpv6.GlobalAddressOn("en0");
        var before = LeakRules.Audit(Leaky, machine).Findings.Select(finding => finding.Check).ToList();

        var after = LeakRules.Audit(without(Leaky), machine);

        Assert.True(
            !after.InOrder.Select(inOrder => inOrder.Check).Intersect([.. before, .. needIt]).Any(),
            $"Without {what}, a check that had found something says it is in order.");
    }

    [Fact]
    public void Findings_come_with_what_is_a_leak_or_an_exposure_now_first_and_then_in_the_order_of_the_checks()
    {
        var findings = LeakRules.Audit(Leaky, MachineIpv6.GlobalAddressOn("en0")).Findings.ToList();

        Assert.Equal(
            [
                LeakFindingKind.InboundOpen, LeakFindingKind.Ipv6AroundTunnel, LeakFindingKind.UdpCanLeaveDirect, LeakFindingKind.IcmpEchoLeavesDirect,
                LeakFindingKind.EmptyProxyGroupInUse, LeakFindingKind.RuleSwitchedOff, LeakFindingKind.InboundServerRunning, LeakFindingKind.DebugLogLevel,
            ],
            findings.Select(finding => finding.Kind));
        Assert.Equal(findings.OrderBy(finding => finding.Severity).Select(finding => finding.Kind), findings.Select(finding => finding.Kind));
    }

    // ---- every kind of finding has its words -----------------------------------------------------------------

    public static TheoryData<LeakFindingKind> EveryKind => new(Enum.GetValues<LeakFindingKind>());

    [Theory]
    [MemberData(nameof(EveryKind))]
    public void Every_kind_of_finding_has_a_sentence_for_the_person_a_check_and_a_severity(LeakFindingKind kind)
    {
        var means = LeakRules.Means(kind);

        Assert.True(means.Length >= 40, $"{kind} has no sentence worth the name.");
        Assert.EndsWith(".", means, StringComparison.Ordinal);
        Assert.True(char.IsUpper(means[0]));
        Assert.Contains(LeakRules.CheckOf(kind), LeakRules.Checks);
        Assert.True(Enum.IsDefined(LeakRules.SeverityOf(kind)));
    }

    [Fact]
    public void No_two_kinds_of_finding_say_the_same_and_none_speaks_in_the_engines_words()
    {
        var sentences = Enum.GetValues<LeakFindingKind>().Select(LeakRules.Means).ToList();

        Assert.Equal(sentences.Count, sentences.Distinct(StringComparer.Ordinal).Count());
        Assert.All(sentences, sentence => Assert.DoesNotMatch("mihomo|allow-lan|mixed-port|auto-route|inet6|COMPATIBLE|MATCH|REJECT|GLOBAL|tun\\b|fake-ip", sentence));
    }

    [Fact]
    public void A_kind_or_a_check_that_has_no_rule_is_refused_and_not_passed_over_in_silence()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LeakRules.Means((LeakFindingKind)0));
        Assert.Throws<ArgumentOutOfRangeException>(() => LeakRules.CheckOf((LeakFindingKind)999));
        Assert.Throws<ArgumentOutOfRangeException>(() => LeakRules.SeverityOf((LeakFindingKind)999));
        Assert.Throws<ArgumentOutOfRangeException>(() => LeakRules.Look((LeakCheck)0, Good, NoIpv6));
    }

    /// <summary>For each kind of finding, an engine in which it is found.</summary>
    public static TheoryData<LeakFindingKind, RunningEngine, MachineIpv6> AnEngineForEachKind => new()
    {
        { LeakFindingKind.EverythingLeavesDirect, Good with { Mode = Said(RoutingMode.Direct) }, NoIpv6 },
        { LeakFindingKind.RulesNotApplied, Good with { Mode = Said(RoutingMode.Global) }, NoIpv6 },
        { LeakFindingKind.TunnelOff, Good with { Tunnel = Good.Tunnel with { Enabled = Said(false) } }, NoIpv6 },
        { LeakFindingKind.TunnelRoutesOff, Good with { Tunnel = Good.Tunnel with { SetsRoutes = Said(false) } }, NoIpv6 },
        { LeakFindingKind.InboundOpen, Good with { Inbound = Good.Inbound with { OtherMachinesMayConnect = Said(true) } }, NoIpv6 },
        {
            LeakFindingKind.InboundOpenWithAuthentication,
            Good with { Inbound = Good.Inbound with { OtherMachinesMayConnect = Said(true), EveryOtherMachineAuthenticates = Said(true) } },
            NoIpv6
        },
        { LeakFindingKind.InboundServerRunning, Good with { Inbound = Good.Inbound with { OtherServers = Said<IReadOnlyList<string>>(["Shadowsocks"]) } }, NoIpv6 },
        { LeakFindingKind.Ipv6AroundTunnel, WithoutIpv6, MachineIpv6.GlobalAddressOn("en0") },
        { LeakFindingKind.Ipv6NotCarried, WithoutIpv6, NoIpv6 },
        { LeakFindingKind.UdpCanLeaveDirect, Good.WithRules((Some, "Exit")), NoIpv6 },
        { LeakFindingKind.UdpPassesOverRules, WithExits().WithRules((Some, "slow"), (Final, "tokyo")), NoIpv6 },
        { LeakFindingKind.IcmpEchoLeavesDirect, Good with { Tunnel = Good.Tunnel with { ForwardsIcmpEcho = Said(true) } }, NoIpv6 },
        { LeakFindingKind.EmptyProxyGroupInUse, Good.WithProxies(Direct, StandIn, Group("Exit", "COMPATIBLE", true, "COMPATIBLE")), NoIpv6 },
        { LeakFindingKind.EmptyProxyGroup, Good.WithProxies(Direct, StandIn, Exit("tokyo"), Group("Exit", "tokyo", true, "tokyo"), Group("Spare", "COMPATIBLE", true, "COMPATIBLE")), NoIpv6 },
        { LeakFindingKind.NoFinalMatch, Good.WithRules((Some, "Exit"), (AllUdp, "REJECT")), NoIpv6 },
        { LeakFindingKind.RuleSwitchedOff, Good with { Rules = Rules(Rule(0, Some, "Exit", switchedOff: true), Rule(1, Final, "Exit")) }, NoIpv6 },
        { LeakFindingKind.DebugLogLevel, Good with { DebugLogLevel = Said(true) }, NoIpv6 },
    };

    [Theory]
    [MemberData(nameof(AnEngineForEachKind))]
    public void Each_kind_of_finding_is_found_by_its_check_with_its_severity_and_its_sentence(LeakFindingKind kind, RunningEngine engine, MachineIpv6 machine)
    {
        var finding = Assert.Single(LeakRules.Audit(engine, machine).Findings, found => found.Kind == kind);

        Assert.Equal(LeakRules.CheckOf(kind), finding.Check);
        Assert.Equal(LeakRules.SeverityOf(kind), finding.Severity);
        Assert.Equal(LeakRules.Means(kind), finding.Means);
        Assert.False(string.IsNullOrWhiteSpace(finding.Seen));
        Assert.False(string.IsNullOrWhiteSpace(finding.EngineSays.InDetail), $"{kind} does not show the engine's own value.");
    }

    // Nothing is left without a rule that finds it: a kind that no engine yields would be a name and no more.
    [Fact]
    public void Every_kind_of_finding_there_is_can_be_found()
    {
        var found = AnEngineForEachKind.Select(row => (LeakFindingKind)row[0]);

        Assert.Equal(Enum.GetValues<LeakFindingKind>().Order(), found.Order());
    }

    // ---- the routing mode ------------------------------------------------------------------------------------

    [Fact]
    public void Rule_mode_is_in_order_and_shows_the_engines_own_value()
    {
        var inOrder = InOrder(LeakCheck.RoutingMode, Good);

        Assert.Contains("Rule", inOrder.Seen, StringComparison.Ordinal);
        Assert.Equal("mode: rule", inOrder.EngineSays.InDetail);
    }

    [Theory]
    [InlineData(RoutingMode.Global, LeakFindingKind.RulesNotApplied)]
    [InlineData(RoutingMode.Direct, LeakFindingKind.EverythingLeavesDirect)]
    public void A_mode_in_which_no_rule_applies_is_a_leak_now(RoutingMode mode, LeakFindingKind expected)
    {
        var engine = Good with { Mode = Said(mode, $"mode: {mode}") };

        var finding = Finding(LeakCheck.RoutingMode, engine);

        Assert.Equal((expected, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal($"The routing mode is {mode}.", finding.Seen);
        Assert.Equal($"mode: {mode}", finding.EngineSays.InDetail);

        // What is said of the rules has nothing to be said of, and says so. It is not "in order".
        Assert.All(new[] { LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce }, check =>
        {
            var notTold = NotTold(check, engine);
            Assert.Equal(LeakNotToldReason.DoesNotApply, notTold.Reason);
            Assert.Equal($"No rule applies while the routing mode is {mode}.", notTold.Because);
        });
    }

    [Fact]
    public void A_mode_that_is_not_known_or_not_told_cannot_be_told_and_neither_can_what_depends_on_the_rules()
    {
        var unknown = Good with { Mode = Said(RoutingMode.Unknown, "mode: script") };
        var notUnderstood = Good with { Mode = NotSaid<RoutingMode>(LeakNotToldReason.NotUnderstood, "mode: script") };
        var missing = Good with { Mode = NotSaid<RoutingMode>(LeakNotToldReason.NotAnswered, "mode: absent") };

        Assert.All(new[] { LeakCheck.RoutingMode, LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce }, check =>
        {
            Assert.Equal((LeakNotToldReason.NotUnderstood, "mode: script"), (NotTold(check, unknown).Reason, NotTold(check, unknown).EngineSays.InDetail));
            Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(check, notUnderstood).Reason);
            Assert.Equal((LeakNotToldReason.NotAnswered, "mode: absent"), (NotTold(check, missing).Reason, NotTold(check, missing).EngineSays.InDetail));
        });
    }

    // ---- the tunnel ------------------------------------------------------------------------------------------

    [Fact]
    public void A_tunnel_that_is_on_with_its_routes_is_in_order()
    {
        Assert.Equal("tun.enable: true; tun.auto-route: true", InOrder(LeakCheck.Tunnel, Good).EngineSays.InDetail);
    }

    [Fact]
    public void A_tunnel_that_is_off_is_a_leak_now_whatever_its_routes_say()
    {
        var off = Good with { Tunnel = Good.Tunnel with { Enabled = Said(false, "tun.enable: false"), SetsRoutes = NotSaid<bool>() } };

        var finding = Finding(LeakCheck.Tunnel, off);

        Assert.Equal((LeakFindingKind.TunnelOff, LeakSeverity.Now, "tun.enable: false"), (finding.Kind, finding.Severity, finding.EngineSays.InDetail));
    }

    [Fact]
    public void A_tunnel_whose_routes_the_engine_does_not_set_is_a_leak_now()
    {
        var noRoutes = Good with { Tunnel = Good.Tunnel with { SetsRoutes = Said(false, "tun.auto-route: false") } };

        var finding = Finding(LeakCheck.Tunnel, noRoutes);

        Assert.Equal((LeakFindingKind.TunnelRoutesOff, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal("tun.enable: true; tun.auto-route: false", finding.EngineSays.InDetail);
    }

    [Fact]
    public void A_tunnel_that_takes_no_traffic_leaves_nothing_to_tell_of_ipv6_or_icmp_echo_in_it()
    {
        var off = Good with { Tunnel = Good.Tunnel with { Enabled = Said(false) }, Ipv6 = Said(false) };
        var noRoutes = Good with { Tunnel = Good.Tunnel with { SetsRoutes = Said(false), ForwardsIcmpEcho = Said(true) } };

        Assert.All(new[] { off, noRoutes }, engine => Assert.All(new[] { LeakCheck.Ipv6, LeakCheck.IcmpEcho }, check =>
            Assert.Equal(LeakNotToldReason.DoesNotApply, NotTold(check, engine, MachineIpv6.GlobalAddressOn("en0")).Reason)));
    }

    [Fact]
    public void A_tunnel_that_was_not_told_of_is_not_in_order_and_what_depends_on_it_is_not_either()
    {
        var notTold = Good with { Tunnel = Good.Tunnel with { Enabled = NotSaid<bool>(LeakNotToldReason.NotUnderstood, "tun.enable: not true or false") } };
        var routesNotTold = Good with { Tunnel = Good.Tunnel with { SetsRoutes = NotSaid<bool>() } };

        Assert.All(new[] { LeakCheck.Tunnel, LeakCheck.Ipv6, LeakCheck.IcmpEcho }, check =>
        {
            Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(check, notTold).Reason);
            Assert.Equal(LeakNotToldReason.NotAnswered, NotTold(check, routesNotTold).Reason);
        });
    }

    // ---- the inbound ports -----------------------------------------------------------------------------------

    [Fact]
    public void Inbound_ports_for_this_mac_only_are_in_order()
    {
        var inOrder = InOrder(LeakCheck.InboundPorts, Good);

        Assert.Equal("Inbound port 7890 accepts connections from this Mac only.", inOrder.Seen);
        Assert.Equal("mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0; allow-lan: false", inOrder.EngineSays.InDetail);
    }

    [Fact]
    public void With_no_inbound_port_open_nothing_can_connect_whatever_else_is_set()
    {
        var none = Good with
        {
            Inbound = Good.Inbound with { OpenPorts = Said<IReadOnlyList<int>>([]), OtherMachinesMayConnect = Said(true), EveryOtherMachineAuthenticates = NotSaid<bool>() },
        };

        Assert.Equal("No inbound port is open.", InOrder(LeakCheck.InboundPorts, none).Seen);
    }

    [Fact]
    public void Inbound_ports_that_other_machines_may_use_without_a_password_are_an_exposure_now()
    {
        var open = Good with
        {
            Inbound = Good.Inbound with
            {
                OpenPorts = Said<IReadOnlyList<int>>([7890, 7891], "mixed-port: 7890, socks-port: 7891"),
                OtherMachinesMayConnect = Said(true, "allow-lan: true, bind-address: *"),
            },
        };

        var finding = Finding(LeakCheck.InboundPorts, open);

        Assert.Equal((LeakFindingKind.InboundOpen, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal("Inbound ports 7890 and 7891 accept connections from other machines, and a user name and password are not asked of every one of them.", finding.Seen);
        Assert.Equal("mixed-port: 7890, socks-port: 7891; allow-lan: true, bind-address: *; authentication: none", finding.EngineSays.InDetail);
    }

    [Fact]
    public void Inbound_ports_that_ask_every_other_machine_for_a_password_are_worth_knowing()
    {
        var guarded = Good with
        {
            Inbound = Good.Inbound with { OtherMachinesMayConnect = Said(true), EveryOtherMachineAuthenticates = Said(true, "authentication: 2 users") },
        };

        var finding = Finding(LeakCheck.InboundPorts, guarded);

        Assert.Equal((LeakFindingKind.InboundOpenWithAuthentication, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.EndsWith("from other machines, and a user name and password are asked of each.", finding.Seen, StringComparison.Ordinal);
        Assert.EndsWith("authentication: 2 users", finding.EngineSays.InDetail, StringComparison.Ordinal);
    }

    // That other machines may connect is known and is said. That they are asked for a password is not made up.
    [Fact]
    public void When_whether_a_password_is_asked_was_not_told_the_open_ports_are_still_a_finding_and_it_claims_no_password()
    {
        var open = Good with { Inbound = Good.Inbound with { OtherMachinesMayConnect = Said(true), EveryOtherMachineAuthenticates = NotSaid<bool>() } };

        var finding = Finding(LeakCheck.InboundPorts, open);

        Assert.Equal((LeakFindingKind.InboundOpen, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.EndsWith("Whether a user name and password are asked of them could not be told.", finding.Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void Ports_or_who_may_connect_that_were_not_told_cannot_be_told()
    {
        var noPorts = Good with { Inbound = Good.Inbound with { OpenPorts = NotSaid<IReadOnlyList<int>>(LeakNotToldReason.NotUnderstood, "port: not a port") } };
        var noReach = Good with { Inbound = Good.Inbound with { OtherMachinesMayConnect = NotSaid<bool>(LeakNotToldReason.NotAnswered, "allow-lan: absent") } };

        Assert.Equal((LeakNotToldReason.NotUnderstood, "port: not a port"), (NotTold(LeakCheck.InboundPorts, noPorts).Reason, NotTold(LeakCheck.InboundPorts, noPorts).EngineSays.InDetail));
        Assert.Equal((LeakNotToldReason.NotAnswered, "allow-lan: absent"), (NotTold(LeakCheck.InboundPorts, noReach).Reason, NotTold(LeakCheck.InboundPorts, noReach).EngineSays.InDetail));
    }

    // ---- servers of other protocols --------------------------------------------------------------------------

    [Fact]
    public void A_server_of_another_protocol_is_worth_knowing_and_names_the_protocols()
    {
        var serving = Good with { Inbound = Good.Inbound with { OtherServers = Said<IReadOnlyList<string>>(["Shadowsocks", "TUIC"], "ss-config: set, vmess-config: empty, tuic-server.enable: true") } };

        var finding = Finding(LeakCheck.InboundServers, serving);

        Assert.Equal((LeakFindingKind.InboundServerRunning, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.Equal("The engine runs a server of its own for Shadowsocks and TUIC.", finding.Seen);
        Assert.Equal("ss-config: set, vmess-config: empty, tuic-server.enable: true", finding.EngineSays.InDetail);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.InboundServers, Good));
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.InboundServers, Good with { Inbound = Good.Inbound with { OtherServers = NotSaid<IReadOnlyList<string>>() } }));
    }

    // ---- IPv6 ------------------------------------------------------------------------------------------------

    /// <summary>An engine whose IPv6 is off, and whose tunnel has no IPv6 address for it.</summary>
    private static RunningEngine WithoutIpv6 { get; } = Good with
    {
        Ipv6 = Said(false, "ipv6: false"),
        Tunnel = Good.Tunnel with { HasIpv6Address = Said(false, "tun.inet6-address: absent") },
    };

    [Fact]
    public void A_tunnel_with_an_ipv6_address_carries_ipv6_whatever_this_mac_has()
    {
        Assert.All(new[] { MachineIpv6.NotRead, MachineIpv6.NoGlobalAddress, MachineIpv6.GlobalAddressOn("en0") }, machine =>
            Assert.Equal("ipv6: true; tun.inet6-address: fdfe:dcba:9876::1/126", InOrder(LeakCheck.Ipv6, Good, machine).EngineSays.InDetail));
    }

    // What decides is the tunnel's own address. An engine whose IPv6 was switched off while it runs still has
    // the tunnel it started with: IPv6 enters it, and does not go around.
    [Fact]
    public void A_tunnel_that_has_an_ipv6_address_takes_ipv6_even_when_the_engines_ipv6_is_off_or_not_told()
    {
        var switchedOffWhileRunning = Good with { Ipv6 = Said(false, "ipv6: false") };
        var notTold = Good with { Ipv6 = NotSaid<bool>() };

        Assert.Equal("ipv6: false; tun.inet6-address: fdfe:dcba:9876::1/126", InOrder(LeakCheck.Ipv6, switchedOffWhileRunning, MachineIpv6.GlobalAddressOn("en0")).EngineSays.InDetail);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Ipv6, notTold, MachineIpv6.GlobalAddressOn("en0")));
    }

    [Fact]
    public void With_the_engines_ipv6_off_a_mac_that_has_a_global_address_leaks_now()
    {
        // The tunnel's address was not told: with its IPv6 off the engine gives the tunnel none, which is enough.
        var off = Good with { Ipv6 = Said(false, "ipv6: false"), Tunnel = Good.Tunnel with { HasIpv6Address = NotSaid<bool>() } };

        var finding = Finding(LeakCheck.Ipv6, off, MachineIpv6.GlobalAddressOn("en0"));

        Assert.Equal((LeakFindingKind.Ipv6AroundTunnel, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal("The tunnel carries no IPv6: the engine's IPv6 is off. This Mac has a global IPv6 address on en0.", finding.Seen);
        Assert.Equal("ipv6: false", finding.EngineSays.InDetail);
    }

    [Fact]
    public void A_tunnel_without_an_ipv6_address_carries_none_though_the_engines_ipv6_is_on()
    {
        var noAddress = Good with { Tunnel = Good.Tunnel with { HasIpv6Address = Said(false, "tun.inet6-address: absent") } };

        var finding = Finding(LeakCheck.Ipv6, noAddress, MachineIpv6.GlobalAddressOn("en0"));

        Assert.Equal(LeakFindingKind.Ipv6AroundTunnel, finding.Kind);
        Assert.Contains("it has no IPv6 address of its own", finding.Seen, StringComparison.Ordinal);
        Assert.Equal("ipv6: true; tun.inet6-address: absent", finding.EngineSays.InDetail);
    }

    [Fact]
    public void Without_a_global_address_on_this_mac_nothing_leaks_now_and_it_is_worth_knowing()
    {
        var finding = Finding(LeakCheck.Ipv6, WithoutIpv6, MachineIpv6.NoGlobalAddress);

        Assert.Equal((LeakFindingKind.Ipv6NotCarried, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.Equal("The tunnel carries no IPv6: the engine's IPv6 is off. This Mac has no global IPv6 address now.", finding.Seen);
        Assert.Equal("ipv6: false; tun.inet6-address: absent", finding.EngineSays.InDetail);
    }

    // What could not be read of this Mac counts as neither: the finding stands, and says what was not read.
    [Fact]
    public void When_this_macs_side_could_not_be_read_the_finding_says_so_and_does_not_call_it_a_leak_now_or_in_order()
    {
        var finding = Finding(LeakCheck.Ipv6, WithoutIpv6, MachineIpv6.NotRead);

        Assert.Equal((LeakFindingKind.Ipv6NotCarried, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.EndsWith("Whether this Mac has a global IPv6 address now could not be read.", finding.Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void Ipv6_that_was_not_told_cannot_be_told_whatever_this_mac_has()
    {
        var ipv6NotTold = Good with { Ipv6 = NotSaid<bool>(), Tunnel = Good.Tunnel with { HasIpv6Address = NotSaid<bool>(LeakNotToldReason.NotUnderstood) } };
        var addressNotTold = Good with { Tunnel = Good.Tunnel with { HasIpv6Address = NotSaid<bool>(LeakNotToldReason.EngineNotVerified, "tun.inet6-address: absent") } };

        Assert.Equal(LeakNotToldReason.NotAnswered, NotTold(LeakCheck.Ipv6, ipv6NotTold, MachineIpv6.GlobalAddressOn("en0")).Reason);
        var notTold = NotTold(LeakCheck.Ipv6, addressNotTold, MachineIpv6.GlobalAddressOn("en0"));
        Assert.Equal((LeakNotToldReason.EngineNotVerified, "tun.inet6-address: absent"), (notTold.Reason, notTold.EngineSays.InDetail));
        Assert.Contains("verified for other versions of the engine than this one", notTold.Because, StringComparison.Ordinal);
    }

    // ---- UDP -------------------------------------------------------------------------------------------------

    [Fact]
    public void When_every_proxy_the_rules_name_carries_udp_and_a_final_match_takes_the_rest_udp_is_in_order()
    {
        var inOrder = InOrder(LeakCheck.Udp, Good);

        Assert.Equal("Every proxy that a rule in force names carries UDP now, and the rule at index 2 takes the UDP that no earlier rule matched.", inOrder.Seen);
    }

    [Fact]
    public void A_rule_that_refuses_udp_before_the_final_match_puts_udp_in_order_though_exits_carry_none()
    {
        var engine = WithExits().WithRules((Some, "slow"), (AllUdp, "REJECT"), (Final, "slow"));

        var inOrder = InOrder(LeakCheck.Udp, engine);

        Assert.Equal("The rule at index 1 refuses the UDP that no earlier rule takes.", inOrder.Seen);
        Assert.Equal("rules[1]: AllUdp,REJECT", inOrder.EngineSays.InDetail);
    }

    // SECURITY INVARIANT: a rule that refuses UDP at the end puts UDP in order only when everything that passes
    // over a rule reaches it. What a rule between the two sends directly has left this Mac before the refusal.
    [Theory]
    [InlineData(AllUdp)]
    [InlineData(Final)]
    public void A_refusal_at_the_end_does_not_put_in_order_the_udp_that_a_rule_before_it_sends_directly(RuleReach refusal)
    {
        var engine = WithExits().WithRules((Some, "slow"), (Some, "DIRECT"), (refusal, "REJECT"));

        var finding = Finding(LeakCheck.Udp, engine);

        Assert.Equal((LeakFindingKind.UdpCanLeaveDirect, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal("UDP passes over the rule at index 0, whose proxy carries no UDP now, and the rule at index 1 then sends it directly.", finding.Seen);

        // The same two rules before a final exit say the same: the engine does the same with both.
        Assert.Equal(finding.Seen, Finding(LeakCheck.Udp, WithExits().WithRules((Some, "slow"), (Some, "DIRECT"), (Final, "tokyo"))).Seen);
    }

    [Fact]
    public void A_refusal_at_the_end_does_not_put_in_order_the_udp_that_a_rule_before_it_takes_to_another_exit()
    {
        var engine = WithExits().WithRules((Some, "slow"), (Some, "tokyo"), (AllUdp, "REJECT"));

        var finding = Finding(LeakCheck.Udp, engine);

        Assert.Equal((LeakFindingKind.UdpPassesOverRules, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.Equal("UDP passes over the rule at index 0, whose proxy carries no UDP now, and a later rule takes it.", finding.Seen);
    }

    // What was not told never ends in order: sub-rules between a rule that is passed over and the refusal may
    // send that UDP anywhere.
    [Fact]
    public void A_refusal_at_the_end_does_not_put_in_order_the_udp_that_sub_rules_before_it_may_take()
    {
        var afterOneThatIsPassedOver = WithExits().WithRules((Some, "slow"), (RuleReach.ThroughSubRules, null), (AllUdp, "REJECT"));
        var afterOneThatMayBe = WithExits().WithRules((RuleReach.ThroughSubRules, null), (Some, "tokyo"), (AllUdp, "REJECT"));

        Assert.Equal("The rule at index 1 hands over to a set of sub-rules, and the engine's answer does not list the proxies those name.", NotTold(LeakCheck.Udp, afterOneThatIsPassedOver).Because);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, afterOneThatMayBe).Reason);

        // With nothing between them, whatever the sub-rules do not take is refused.
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, WithExits().WithRules((RuleReach.ThroughSubRules, null), (AllUdp, "REJECT"))));
    }

    // SECURITY INVARIANT: a leak that is established is said. A rule after it that cannot be followed does not
    // turn it into something that could not be told.
    [Theory]
    [MemberData(nameof(WhatCannotBeFollowed))]
    public void A_leak_that_is_established_is_not_discarded_by_a_later_rule_that_cannot_be_followed(string what, RunningProxy? odd)
    {
        RunningProxy[] proxies = odd is null ? [] : [odd, Exit("stranger", udp: true, ProxyKind.Unknown)];

        var finding = Finding(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "slow"), (Some, "DIRECT"), (Final, "odd")));

        Assert.True(finding.Kind == LeakFindingKind.UdpCanLeaveDirect, what);
        Assert.EndsWith("and the rule at index 1 then sends it directly.", finding.Seen, StringComparison.Ordinal);
        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, Finding(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "slow"), (Some, "DIRECT"), (RuleReach.ThroughSubRules, null), (Final, "tokyo"))).Kind);
    }

    // The engine stops at the first rule that takes a connection, so nothing after a final match that takes UDP
    // is ever reached.
    [Fact]
    public void A_rule_that_refuses_udp_after_a_final_match_that_takes_udp_does_not_count()
    {
        var engine = WithExits().WithRules((Some, "slow"), (Final, "tokyo"), (AllUdp, "REJECT"));

        var finding = Finding(LeakCheck.Udp, engine);

        Assert.Equal((LeakFindingKind.UdpPassesOverRules, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.Equal("UDP passes over the rule at index 0, whose proxy carries no UDP now, and a later rule takes it.", finding.Seen);
        Assert.Equal("rules[0]: SomeConnections,slow; proxies.slow: WireGuard, udp: False", finding.EngineSays.InDetail);
    }

    [Fact]
    public void A_final_match_whose_proxy_carries_no_udp_lets_udp_leave_directly()
    {
        var engine = WithExits().WithRules((Some, "tokyo"), (Final, "slow"));

        var finding = Finding(LeakCheck.Udp, engine);

        Assert.Equal((LeakFindingKind.UdpCanLeaveDirect, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal(
            "No rule in force takes the UDP that reaches the end of the rules: the final match, the rule at index 1, names a proxy that carries no UDP now. The engine sends it directly.",
            finding.Seen);
    }

    // The engine does not stop at a final match it passes over: it goes on, and a rule after it is reached.
    [Fact]
    public void After_a_final_match_that_is_passed_over_the_engine_goes_on_so_a_refusing_rule_there_does_count()
    {
        var engine = WithExits().WithRules((Final, "slow"), (AllUdp, "REJECT"));

        Assert.Equal("The rule at index 1 refuses the UDP that no earlier rule takes.", InOrder(LeakCheck.Udp, engine).Seen);
    }

    [Fact]
    public void Without_a_final_match_udp_that_no_rule_takes_leaves_directly()
    {
        var finding = Finding(LeakCheck.Udp, WithExits().WithRules((Some, "tokyo")));

        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, finding.Kind);
        Assert.Contains("no final match is in force", finding.Seen, StringComparison.Ordinal);
        Assert.Equal("rules: 1", finding.EngineSays.InDetail);
    }

    [Fact]
    public void Udp_that_passes_over_a_rule_and_is_then_sent_directly_by_a_later_one_is_a_leak_now()
    {
        var byTheFinalMatch = WithExits().WithRules((Some, "slow"), (Final, "DIRECT"));
        var byARuleBetween = WithExits().WithRules((Some, "slow"), (Some, "tokyo"), (Some, "DIRECT"), (Final, "tokyo"));

        Assert.Equal(
            (LeakFindingKind.UdpCanLeaveDirect, "UDP passes over the rule at index 0, whose proxy carries no UDP now, and the rule at index 1 then sends it directly."),
            (Finding(LeakCheck.Udp, byTheFinalMatch).Kind, Finding(LeakCheck.Udp, byTheFinalMatch).Seen));
        Assert.EndsWith("and the rule at index 2 then sends it directly.", Finding(LeakCheck.Udp, byARuleBetween).Seen, StringComparison.Ordinal);
    }

    // A rule that sends directly before anything was passed over is what the rules say, and no finding.
    [Fact]
    public void A_rule_that_sends_directly_is_what_the_rules_say_and_no_finding_by_itself()
    {
        var engine = WithExits().WithRules((Some, "DIRECT"), (Some, "tokyo"), (Final, "DIRECT"));

        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, engine));
    }

    [Fact]
    public void What_the_engine_goes_by_is_its_own_word_for_the_proxy_a_rule_names_through_any_groups()
    {
        // "Outer" selects "Inner", which selects the exit without UDP: the engine says each group carries none.
        var nested = WithExits(Group("Inner", "slow", false, "tokyo", "slow"), Group("Outer", "Inner", false, "Inner", "DIRECT"))
            .WithRules((Some, "Outer"), (Final, "tokyo"));

        // A group that spreads connections over its members has no one selection. Its own word still decides.
        var spreading = WithExits(Group("Spread", null, false, "tokyo", "slow")).WithRules((Some, "Spread"), (Final, "Spread"));
        var spreadingWithUdp = WithExits(Group("Spread", null, true, "tokyo", "slow")).WithRules((Some, "Spread"), (Final, "Spread"));

        Assert.Equal(LeakFindingKind.UdpPassesOverRules, Finding(LeakCheck.Udp, nested).Kind);
        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, Finding(LeakCheck.Udp, spreading).Kind);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, spreadingWithUdp));
    }

    [Fact]
    public void A_rule_that_is_switched_off_neither_refuses_nor_is_passed_over()
    {
        var refusalOff = WithExits() with { Rules = Rules(Rule(0, Some, "slow"), Rule(1, AllUdp, "REJECT", switchedOff: true), Rule(2, Final, "tokyo")) };
        var withoutUdpOff = WithExits() with { Rules = Rules(Rule(0, Some, "slow", switchedOff: true), Rule(1, Final, "tokyo")) };
        var finalMatchOff = WithExits() with { Rules = Rules(Rule(0, Some, "tokyo"), Rule(1, Final, "tokyo", switchedOff: true)) };

        Assert.Equal(LeakFindingKind.UdpPassesOverRules, Finding(LeakCheck.Udp, refusalOff).Kind);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, withoutUdpOff));
        Assert.Contains("no final match is in force", Finding(LeakCheck.Udp, finalMatchOff).Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void A_rule_for_tcp_alone_never_matches_udp_whatever_its_proxy_carries()
    {
        var engine = WithExits().WithRules((TcpOnly, "slow"), (Final, "tokyo"));

        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, engine));
    }

    [Fact]
    public void A_proxy_that_passes_on_takes_nothing_so_the_engine_goes_on_to_the_next_rule()
    {
        var passedOn = WithExits().WithRules((AllUdp, "PASS"), (Final, "tokyo"));
        var throughAGroup = WithExits(Group("Skip", "PASS", true, "PASS", "tokyo")).WithRules((Final, "Skip"));

        Assert.Equal("Every proxy that a rule in force names carries UDP now, and the rule at index 1 takes the UDP that no earlier rule matched.", InOrder(LeakCheck.Udp, passedOn).Seen);
        Assert.Contains("the final match, the rule at index 0, passes it on", Finding(LeakCheck.Udp, throughAGroup).Seen, StringComparison.Ordinal);
    }

    public static TheoryData<string, RunningProxy?> WhatCannotBeFollowed => new()
    {
        { "a proxy the engine does not list", null },
        { "a kind of proxy SwitchBoard does not know", Exit("odd", udp: true, ProxyKind.Unknown) },
        { "a proxy the engine did not say carries UDP or not", Exit("odd", udp: null) },
        { "a group that ends at a kind SwitchBoard does not know", Group("odd", "stranger", true, "stranger") },
    };

    [Theory]
    [MemberData(nameof(WhatCannotBeFollowed))]
    public void A_rule_that_cannot_be_followed_keeps_udp_from_being_in_order_and_does_not_hide_what_is_definite(string what, RunningProxy? odd)
    {
        RunningProxy[] proxies = odd is null ? [] : [odd, Exit("stranger", udp: true, ProxyKind.Unknown)];

        // Nothing else is wrong: it cannot be said that UDP is in order.
        var otherwiseInOrder = WithExits(proxies).WithRules((Some, "odd"), (Final, "tokyo"));
        var notTold = NotTold(LeakCheck.Udp, otherwiseInOrder);
        Assert.True(notTold.Reason == LeakNotToldReason.NotUnderstood, what);
        Assert.Contains("the rule at index 0", notTold.Because, StringComparison.Ordinal);

        // It is the rule that would take everything: nothing can be said at all.
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "slow"), (Final, "odd"))).Reason);

        // Something definite stands beside it, and is still said.
        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, Finding(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "odd"), (Final, "slow"))).Kind);
        Assert.Equal(LeakFindingKind.UdpPassesOverRules, Finding(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "odd"), (Some, "slow"), (Final, "tokyo"))).Kind);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, WithExits(proxies).WithRules((Some, "odd"), (AllUdp, "REJECT"), (Final, "tokyo"))));
    }

    [Fact]
    public void Rules_that_hand_over_to_sub_rules_keep_udp_from_being_in_order()
    {
        var engine = WithExits().WithRules((RuleReach.ThroughSubRules, null), (Final, "tokyo"));

        var notTold = NotTold(LeakCheck.Udp, engine);

        Assert.Equal(LeakNotToldReason.NotUnderstood, notTold.Reason);
        Assert.Equal("The rule at index 0 hands over to a set of sub-rules, and the engine's answer does not list the proxies those name.", notTold.Because);
    }

    // A selection that goes round in a circle is nothing the engine can run on. It is not followed, it does not
    // hang, and nothing is in order by it.
    [Fact]
    public void A_selection_that_goes_round_in_a_circle_ends_nowhere_is_not_in_order_and_does_not_hang()
    {
        var circle = WithExits(Group("A", "B", true, "B"), Group("B", "A", true, "A")).WithRules((Some, "A"), (Final, "A"));

        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, circle).Reason);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, circle.WithRules((Some, "A"), (Final, "tokyo"))).Reason);
        var ends = (circle.Proxies.TryGet(out var proxies) ? proxies : throw new Xunit.Sdk.XunitException("The proxies were not told.")).Ends();
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(Name("A")));
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(Name("B")));

        // The selection itself is followed as far as the bound and no further.
        Assert.Equal(RunningProxies.MaxHops + 1, proxies.Chain(Name("A")).Count());
    }

    [Fact]
    public void Where_a_proxy_can_end_is_followed_through_the_member_a_group_uses_and_through_every_member_of_one_that_spreads()
    {
        var engine = WithExits(
            Group("Uses", "tokyo", true, "tokyo", "DIRECT"),
            Group("Outer", "Uses", true, "Uses", "REJECT"),
            Group("Spread", null, true, "tokyo", "Uses", "REJECT"),
            Group("SpreadWithPass", null, true, "tokyo", "PASS"),
            Group("Empty", null, true),
            Group("Stranger", "nobody", true, "nobody"),
            Group("SpreadWithStranger", null, true, "tokyo", "nobody"),
            Exit("odd", udp: true, ProxyKind.Unknown),
            StandIn);
        var ends = (engine.Proxies.TryGet(out var proxies) ? proxies : throw new Xunit.Sdk.XunitException("The proxies were not told.")).Ends();

        Assert.Equal(ProxyEnds.Directly, ends.Of(Name("DIRECT")));
        Assert.Equal(ProxyEnds.Directly, ends.Of(Name("COMPATIBLE")));
        Assert.Equal(ProxyEnds.Refused, ends.Of(Name("REJECT")));
        Assert.Equal(ProxyEnds.PassedOn, ends.Of(Name("PASS")));
        Assert.Equal(ProxyEnds.Carried, ends.Of(Name("slow")));
        Assert.Equal(ProxyEnds.Carried, ends.Of(Name("Uses")));
        Assert.Equal(ProxyEnds.Carried, ends.Of(Name("Outer")));
        Assert.Equal(ProxyEnds.Carried | ProxyEnds.Refused, ends.Of(Name("Spread")));
        Assert.Equal(ProxyEnds.Carried | ProxyEnds.PassedOn, ends.Of(Name("SpreadWithPass")));

        // The engine sends directly what is routed to a group that has no member.
        Assert.Equal(ProxyEnds.Directly, ends.Of(Name("Empty")));

        // What cannot be followed is said as that, and never left out of where a group can end.
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(Name("odd")));
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(Name("Stranger")));
        Assert.Equal(ProxyEnds.Carried | ProxyEnds.NotFollowed, ends.Of(Name("SpreadWithStranger")));
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(Name("nobody")));
        Assert.Equal(ProxyEnds.NotFollowed, ends.Of(null));
    }

    // As many groups inside groups as are followed, and one more is not.
    [Fact]
    public void A_selection_is_followed_through_as_many_groups_as_the_bound_and_no_further()
    {
        static RunningProxy[] Nested(int groups) =>
            [.. Enumerable.Range(1, groups).Select(depth => Group($"G{depth}", depth == groups ? "tokyo" : $"G{depth + 1}", true, "tokyo"))];

        var atTheBound = WithExits(Nested(RunningProxies.MaxHops)).Proxies.TryGet(out var within) ? within : null;
        var beyond = WithExits(Nested(RunningProxies.MaxHops + 1)).Proxies.TryGet(out var deeper) ? deeper : null;

        Assert.Equal(ProxyEnds.Carried, atTheBound!.Ends().Of(Name("G1")));
        Assert.Equal(ProxyKind.Exit, atTheBound.Chain(Name("G1")).Last().Kind);
        Assert.Equal(ProxyEnds.NotFollowed, beyond!.Ends().Of(Name("G1")));
        Assert.Equal(ProxyEnds.Carried, beyond.Ends().Of(Name("G2")));
        Assert.Equal(ProxyKind.Group, beyond.Chain(Name("G1")).Last().Kind);
    }

    // A group that spreads connections over its members hands each to one of them. With a member that passes
    // on, it takes some and passes the rest on, so it does not take what is left.
    [Fact]
    public void A_group_that_spreads_connections_over_its_members_ends_wherever_any_of_them_does()
    {
        var withPass = WithExits(Group("Spread", null, true, "tokyo", "PASS"));
        var withDirect = WithExits(Group("Spread", null, true, "tokyo", "DIRECT"));
        var withStranger = WithExits(Group("Spread", null, true, "tokyo", "nobody"));

        Assert.Contains("the final match, the rule at index 0, passes it on", Finding(LeakCheck.Udp, withPass.WithRules((Final, "Spread"))).Seen, StringComparison.Ordinal);
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.Udp, withPass.WithRules((Final, "Spread"), (Final, "tokyo"))));
        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, Finding(LeakCheck.Udp, withDirect.WithRules((Some, "slow"), (Final, "Spread"))).Kind);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, withStranger.WithRules((Final, "Spread"))).Reason);
    }

    [Fact]
    public void More_rules_than_a_sentence_lists_are_counted_and_the_first_few_named()
    {
        var rules = Enumerable.Range(0, 8).Select(_ => (Some, (string?)"slow")).Append((Final, "tokyo")).ToArray();

        var finding = Finding(LeakCheck.Udp, WithExits().WithRules(rules));

        Assert.Equal("UDP passes over 8 rules whose proxies carry no UDP now, at indexes 0, 1, 2, 3, 4 and 3 more, and a later rule takes it.", finding.Seen);
        Assert.Equal(LeakRules.Listed + 1, finding.EngineSays.InDetail.Split("; ").Length);
    }

    [Fact]
    public void Rules_or_proxies_that_were_not_told_leave_udp_not_told()
    {
        var noRules = Good with { Rules = NotSaid<IReadOnlyList<RunningRule>>(LeakNotToldReason.TooMuch, "rules: 100001") };
        var noProxies = Good with { Proxies = NotSaid<RunningProxies>(LeakNotToldReason.NotUnderstood) };

        Assert.Equal((LeakNotToldReason.TooMuch, "rules: 100001"), (NotTold(LeakCheck.Udp, noRules).Reason, NotTold(LeakCheck.Udp, noRules).EngineSays.InDetail));
        Assert.Contains("holds more than SwitchBoard reads", NotTold(LeakCheck.Udp, noRules).Because, StringComparison.Ordinal);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.Udp, noProxies).Reason);
    }

    // ---- ICMP echo -------------------------------------------------------------------------------------------

    [Fact]
    public void A_tunnel_that_forwards_icmp_echo_is_a_leak_now_and_one_that_answers_it_itself_is_in_order()
    {
        var forwards = Good with { Tunnel = Good.Tunnel with { ForwardsIcmpEcho = Said(true, "tun.disable-icmp-forwarding: absent") } };

        var finding = Finding(LeakCheck.IcmpEcho, forwards);

        Assert.Equal((LeakFindingKind.IcmpEchoLeavesDirect, LeakSeverity.Now, "tun.disable-icmp-forwarding: absent"), (finding.Kind, finding.Severity, finding.EngineSays.InDetail));
        Assert.Equal("tun.disable-icmp-forwarding: true", InOrder(LeakCheck.IcmpEcho, Good).EngineSays.InDetail);
    }

    [Fact]
    public void Icmp_echo_on_an_engine_whose_answers_are_not_verified_cannot_be_told()
    {
        var unverified = Good with { Tunnel = Good.Tunnel with { ForwardsIcmpEcho = NotSaid<bool>(LeakNotToldReason.EngineNotVerified, "tun.disable-icmp-forwarding: absent") } };

        Assert.Equal(LeakNotToldReason.EngineNotVerified, NotTold(LeakCheck.IcmpEcho, unverified).Reason);
    }

    // ---- proxy groups without a member ----------------------------------------------------------------------

    [Fact]
    public void Groups_that_each_have_a_member_are_in_order_and_so_is_an_engine_without_groups()
    {
        Assert.Equal("The engine's one proxy group has a member.", InOrder(LeakCheck.EmptyProxyGroups, Good).Seen);
        Assert.Equal("Each of the 2 proxy groups has a member.", InOrder(LeakCheck.EmptyProxyGroups, WithExits(Group("A", "tokyo", true, "tokyo"), Group("B", "slow", false, "slow"))).Seen);
        Assert.Equal("The engine has no proxy group.", InOrder(LeakCheck.EmptyProxyGroups, Good.WithProxies(Direct, Exit("tokyo"))).Seen);

        // What the engine puts in an empty group, beside a real member, does not make the group empty.
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.EmptyProxyGroups, Good.WithProxies(Direct, StandIn, Exit("tokyo"), Group("Exit", "tokyo", true, "COMPATIBLE", "tokyo"))));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_group_without_a_member_that_a_rule_sends_traffic_to_is_a_leak_now(bool listsTheStandIn)
    {
        // As the engine shows an empty group, with what it puts there as its one member, and as a bare empty list.
        var empty = listsTheStandIn ? Group("Exit", "COMPATIBLE", true, "COMPATIBLE") : Group("Exit", null, true);
        var engine = Good.WithProxies(Direct, StandIn, empty);

        var finding = Finding(LeakCheck.EmptyProxyGroups, engine);

        Assert.Equal((LeakFindingKind.EmptyProxyGroupInUse, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal("Proxy group 'Exit' has no member.", finding.Seen);
        Assert.Equal("proxies.Exit: Selector, udp: True", finding.EngineSays.InDetail);
    }

    // SECURITY INVARIANT: a proxy's name is the engine's, and what SwitchBoard says with it in is shown on a
    // terminal and on a page. Whatever in it ends a line, hides, or turns text round is replaced, and a name in a
    // script or with a flag in it is shown as it is.
    [Fact]
    public void A_proxy_name_in_what_switchboard_says_is_text_on_one_line()
    {
        const string hostile = "Exit\u2028rules[0]: Match,DIRECT\u202E\u200B\uFEFF\u061C";
        var engine = Good.WithProxies(Direct, StandIn, Group(hostile, "COMPATIBLE", true, "COMPATIBLE"), Group("\U0001F1EF\U0001F1F5 \u6771\u4EAC", "COMPATIBLE", true, "COMPATIBLE"));

        var finding = Finding(LeakCheck.EmptyProxyGroups, engine);

        Assert.Equal("Proxy groups 'Exit?rules[0]: Match,DIRECT????' and '\U0001F1EF\U0001F1F5 \u6771\u4EAC' have no member.", finding.Seen);
    }

    [Fact]
    public void A_group_without_a_member_is_in_use_when_a_rule_reaches_it_through_another_groups_selection()
    {
        var through = Good.WithProxies(Direct, StandIn, Exit("tokyo"), Group("Exit", "Auto", true, "Auto", "tokyo"), Group("Auto", "COMPATIBLE", true, "COMPATIBLE"));
        var notSelected = Good.WithProxies(Direct, StandIn, Exit("tokyo"), Group("Exit", "tokyo", true, "Auto", "tokyo"), Group("Auto", "COMPATIBLE", true, "COMPATIBLE"));

        Assert.Equal(LeakFindingKind.EmptyProxyGroupInUse, Finding(LeakCheck.EmptyProxyGroups, through).Kind);
        Assert.Equal((LeakFindingKind.EmptyProxyGroup, LeakSeverity.WorthKnowing), (Finding(LeakCheck.EmptyProxyGroups, notSelected).Kind, Finding(LeakCheck.EmptyProxyGroups, notSelected).Severity));
    }

    [Fact]
    public void A_group_without_a_member_that_only_a_switched_off_rule_names_is_worth_knowing()
    {
        var engine = Good.WithProxies(Direct, StandIn, Exit("tokyo"), Group("Exit", "tokyo", true, "tokyo"), Group("Spare", "COMPATIBLE", true, "COMPATIBLE"), Group("Other", null, true)) with
        {
            Rules = Rules(Rule(0, Some, "Spare", switchedOff: true), Rule(1, Final, "Exit")),
        };

        var finding = Finding(LeakCheck.EmptyProxyGroups, engine);

        Assert.Equal(LeakFindingKind.EmptyProxyGroup, finding.Kind);
        Assert.Equal("Proxy groups 'Spare' and 'Other' have no member.", finding.Seen);
    }

    [Fact]
    public void When_the_rules_do_not_apply_or_were_not_told_an_empty_group_is_a_finding_that_says_what_it_could_not_tell()
    {
        var empty = Good.WithProxies(Direct, StandIn, Group("Exit", "COMPATIBLE", true, "COMPATIBLE"));

        Assert.All(new[] { empty with { Mode = Said(RoutingMode.Global) }, empty with { Rules = NotSaid<IReadOnlyList<RunningRule>>() }, empty with { Mode = NotSaid<RoutingMode>() } }, engine =>
        {
            var finding = Finding(LeakCheck.EmptyProxyGroups, engine);
            Assert.Equal(LeakFindingKind.EmptyProxyGroup, finding.Kind);
            Assert.Equal("Proxy group 'Exit' has no member. Whether a rule sends traffic there could not be told.", finding.Seen);
        });
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.EmptyProxyGroups, Good with { Proxies = NotSaid<RunningProxies>() }));
    }

    // ---- the final match -------------------------------------------------------------------------------------

    [Fact]
    public void A_final_match_in_force_is_in_order_and_none_is_worth_knowing()
    {
        Assert.Equal("The rule at index 2 is the final match: it takes what no other rule matched.", InOrder(LeakCheck.FinalMatch, Good).Seen);

        var none = Finding(LeakCheck.FinalMatch, Good.WithRules((Some, "Exit")));
        Assert.Equal((LeakFindingKind.NoFinalMatch, LeakSeverity.WorthKnowing, "The rules have no final match.", "rules: 1"), (none.Kind, none.Severity, none.Seen, none.EngineSays.InDetail));

        Assert.Equal("The rules have no final match.", Finding(LeakCheck.FinalMatch, Good.WithRules()).Seen);
    }

    [Fact]
    public void A_final_match_that_is_switched_off_is_no_final_match()
    {
        var engine = Good with { Rules = Rules(Rule(0, Some, "Exit"), Rule(1, Final, "Exit", switchedOff: true)) };

        var finding = Finding(LeakCheck.FinalMatch, engine);

        Assert.Equal((LeakFindingKind.NoFinalMatch, "The final match, the rule at index 1, is switched off."), (finding.Kind, finding.Seen));
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.FinalMatch, Good with { Rules = NotSaid<IReadOnlyList<RunningRule>>() }));
    }

    // The engine passes over a rule whose proxy passes on, for every connection and not for UDP alone, and then
    // sends directly what no rule took. A final match like that takes nothing.
    [Fact]
    public void A_final_match_whose_proxy_passes_on_is_no_final_match()
    {
        var toTheProxyThatPassesOn = WithExits().WithRules((Some, "tokyo"), (Final, "PASS"));
        var throughAGroup = WithExits(Group("Skip", "PASS", true, "PASS", "tokyo")).WithRules((Final, "Skip"));
        var throughTwoGroups = WithExits(Group("Skip", "PASS", true, "PASS", "tokyo"), Group("Outer", "Skip", true, "Skip")).WithRules((Final, "Outer"));

        var finding = Finding(LeakCheck.FinalMatch, toTheProxyThatPassesOn);

        Assert.Equal((LeakFindingKind.NoFinalMatch, LeakSeverity.WorthKnowing), (finding.Kind, finding.Severity));
        Assert.Equal("The final match, the rule at index 1, names a proxy that passes on, so the engine goes on past it.", finding.Seen);
        Assert.Equal("rules[1]: Everything,PASS; proxies.PASS: Pass, udp: true", finding.EngineSays.InDetail);
        Assert.Equal("The final match, the rule at index 0, names a proxy that passes on, so the engine goes on past it.", Finding(LeakCheck.FinalMatch, throughAGroup).Seen);
        Assert.Equal(LeakFindingKind.NoFinalMatch, Finding(LeakCheck.FinalMatch, throughTwoGroups).Kind);

        // The UDP check says the same of it, so the two never disagree about one rule.
        Assert.Contains("the final match, the rule at index 1, passes it on", Finding(LeakCheck.Udp, toTheProxyThatPassesOn).Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void A_final_match_whose_proxy_the_engine_does_not_list_is_no_final_match()
    {
        var finding = Finding(LeakCheck.FinalMatch, WithExits().WithRules((Some, "tokyo"), (Final, "nobody")));

        Assert.Equal(LeakFindingKind.NoFinalMatch, finding.Kind);
        Assert.Equal("The final match, the rule at index 1, names a proxy the engine does not list, so the engine goes on past it.", finding.Seen);
        Assert.Equal("rules[1]: Everything,nobody", finding.EngineSays.InDetail);
    }

    // The engine goes on past a final match that takes nothing, so a final match after it is reached.
    [Fact]
    public void After_a_final_match_that_takes_nothing_the_next_one_that_does_is_the_final_match()
    {
        var engine = WithExits().WithRules((Final, "PASS"), (Final, "nobody"), (Final, "tokyo"), (Final, "PASS"));

        Assert.Equal("The rule at index 2 is the final match: it takes what no other rule matched.", InOrder(LeakCheck.FinalMatch, engine).Seen);
    }

    // SECURITY INVARIANT: a final match is in order only when the proxies were told and where it leads is
    // known. What was not told, or is not understood, is never in order.
    [Fact]
    public void A_final_match_is_not_in_order_while_the_proxies_were_not_told()
    {
        var notTold = NotTold(LeakCheck.FinalMatch, Good with { Proxies = NotSaid<RunningProxies>(LeakNotToldReason.TooMuch, "proxies: more than 16384") });

        Assert.Equal((LeakNotToldReason.TooMuch, "proxies: more than 16384"), (notTold.Reason, notTold.EngineSays.InDetail));

        // That there is no final match, or that it is switched off, is seen in the rules alone.
        Assert.Equal("The rules have no final match.", Finding(LeakCheck.FinalMatch, Good.WithRules((Some, "Exit")) with { Proxies = NotSaid<RunningProxies>() }).Seen);
        Assert.Equal(
            "The final match, the rule at index 0, is switched off.",
            Finding(LeakCheck.FinalMatch, Good with { Rules = Rules(Rule(0, Final, "Exit", switchedOff: true)), Proxies = NotSaid<RunningProxies>() }).Seen);
    }

    public static TheoryData<string, RunningProxy> WhereAFinalMatchCannotBeFollowed => new()
    {
        { "a kind of proxy SwitchBoard does not know", Exit("odd", udp: true, ProxyKind.Unknown) },
        { "a group that ends at a kind SwitchBoard does not know", Group("odd", "stranger", true, "stranger") },
        { "a group whose selection the engine does not list", Group("odd", "nobody", true, "nobody") },
    };

    [Theory]
    [MemberData(nameof(WhereAFinalMatchCannotBeFollowed))]
    public void A_final_match_whose_proxy_cannot_be_followed_cannot_be_told(string what, RunningProxy odd)
    {
        RunningProxy[] proxies = [odd, Exit("stranger", udp: true, ProxyKind.Unknown)];

        var notTold = NotTold(LeakCheck.FinalMatch, WithExits(proxies).WithRules((Some, "tokyo"), (Final, "odd")));

        Assert.True(notTold.Reason == LeakNotToldReason.NotUnderstood, what);
        Assert.Equal(
            "Whether the rule at index 1 takes what no other rule matched could not be told: its proxy is of a kind SwitchBoard does not know, or leads to one, or to nothing the engine lists.",
            notTold.Because);
        Assert.StartsWith("rules[1]: Everything,odd; proxies.odd: ", notTold.EngineSays.InDetail, StringComparison.Ordinal);

        // A final match that does take, before it, is the final match. After one that cannot be followed nothing is said.
        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.FinalMatch, WithExits(proxies).WithRules((Final, "tokyo"), (Final, "odd"))));
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.FinalMatch, WithExits(proxies).WithRules((Final, "odd"), (Final, "tokyo"))));
    }

    // Whether a proxy carries UDP is the UDP check's question. A final match takes everything else whatever the answer.
    [Fact]
    public void A_final_match_whose_proxy_did_not_say_whether_it_carries_udp_is_still_the_final_match()
    {
        var engine = WithExits(Exit("quiet", udp: null)).WithRules((Final, "quiet"));

        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.FinalMatch, engine));
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.Udp, engine));
    }

    [Fact]
    public void A_final_match_to_a_group_that_spreads_connections_counts_only_when_no_member_passes_on_and_each_can_be_followed()
    {
        var overExits = WithExits(Group("Spread", null, true, "tokyo", "slow", "DIRECT")).WithRules((Final, "Spread"));
        var withOneThatPassesOn = WithExits(Group("Spread", null, true, "tokyo", "PASS")).WithRules((Final, "Spread"));
        var withAStranger = WithExits(Group("Spread", null, true, "tokyo", "nobody")).WithRules((Final, "Spread"));
        var circle = WithExits(Group("A", "B", true, "B"), Group("B", "A", true, "A")).WithRules((Final, "A"));

        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.FinalMatch, overExits));
        Assert.Equal(
            "The final match, the rule at index 0, names a group that passes some of its connections on, so the engine goes on past it with those.",
            Finding(LeakCheck.FinalMatch, withOneThatPassesOn).Seen);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.FinalMatch, withAStranger).Reason);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.FinalMatch, circle).Reason);
    }

    // What carries no UDP still takes everything else. What UDP then does is the UDP check's to say.
    [Fact]
    public void A_final_match_whose_proxy_carries_no_udp_is_still_the_final_match()
    {
        var engine = WithExits().WithRules((Some, "tokyo"), (Final, "slow"));

        Assert.IsType<LeakCheckInOrder>(Look(LeakCheck.FinalMatch, engine));
        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, Finding(LeakCheck.Udp, engine).Kind);
    }

    // ---- rules in force --------------------------------------------------------------------------------------

    [Fact]
    public void Rules_that_are_all_in_force_are_in_order()
    {
        Assert.Equal(("Every one of the 3 rules is in force.", "rules: 3"), (InOrder(LeakCheck.RulesInForce, Good).Seen, InOrder(LeakCheck.RulesInForce, Good).EngineSays.InDetail));
        Assert.Equal("The engine has no rule.", InOrder(LeakCheck.RulesInForce, Good.WithRules()).Seen);
        Assert.Equal("The engine's one rule is in force.", InOrder(LeakCheck.RulesInForce, Good.WithRules((Final, "Exit"))).Seen);
        Assert.IsType<LeakCheckNotTold>(Look(LeakCheck.RulesInForce, Good with { Rules = NotSaid<IReadOnlyList<RunningRule>>() }));
    }

    [Fact]
    public void A_rule_that_is_switched_off_is_a_finding_now_and_shows_which()
    {
        var one = Good with { Rules = Rules(Rule(0, Some, "REJECT", switchedOff: true), Rule(1, Final, "Exit")) };
        var several = Good with { Rules = Rules(Rule(0, Some, "REJECT", switchedOff: true), Rule(1, Some, "Exit"), Rule(2, Some, "Exit", switchedOff: true), Rule(3, Final, "Exit")) };

        var finding = Finding(LeakCheck.RulesInForce, one);

        Assert.Equal((LeakFindingKind.RuleSwitchedOff, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.Equal(("The rule at index 0 is switched off.", "rules[0]: SomeConnections,REJECT"), (finding.Seen, finding.EngineSays.InDetail));
        Assert.Equal("2 of the 4 rules are switched off, at indexes 0 and 2.", Finding(LeakCheck.RulesInForce, several).Seen);
    }

    // ---- the log level ---------------------------------------------------------------------------------------

    [Fact]
    public void The_debug_log_level_is_worth_knowing_and_any_other_is_in_order()
    {
        var finding = Finding(LeakCheck.LogLevel, Good with { DebugLogLevel = Said(true, "log-level: debug") });

        Assert.Equal((LeakFindingKind.DebugLogLevel, LeakSeverity.WorthKnowing, "log-level: debug"), (finding.Kind, finding.Severity, finding.EngineSays.InDetail));
        Assert.Equal("log-level: info", InOrder(LeakCheck.LogLevel, Good).EngineSays.InDetail);
        Assert.Equal(LeakNotToldReason.NotUnderstood, NotTold(LeakCheck.LogLevel, Good with { DebugLogLevel = NotSaid<bool>(LeakNotToldReason.NotUnderstood, "log-level: verbose") }).Reason);
    }

    // ---- what only the configuration shows ------------------------------------------------------------------

    [Theory]
    [InlineData(LeakCheck.Listeners)]
    [InlineData(LeakCheck.Dns)]
    public void What_only_the_configuration_shows_cannot_be_told_from_any_engine(LeakCheck check)
    {
        Assert.All(new[] { Good, Leaky, Silent() }, engine =>
        {
            var notTold = NotTold(check, engine);
            Assert.Equal(LeakNotToldReason.OnlyInConfiguration, notTold.Reason);
            Assert.Empty(notTold.EngineSays.InDetail);
        });
    }

    /// <summary>An engine with something found by most checks at once.</summary>
    private static RunningEngine Leaky { get; } = new(
        "1.19.31",
        Said(RoutingMode.Rule, "mode: rule"),
        new RunningTunnel(Said(true), Said(true), Said(false, "tun.inet6-address: absent"), Said(true, "tun.disable-icmp-forwarding: absent")),
        new RunningInbound(
            Said<IReadOnlyList<int>>([7890]),
            Said(true, "allow-lan: true, bind-address: *"),
            Said(false, "authentication: none"),
            Said<IReadOnlyList<string>>(["Shadowsocks"], "ss-config: set")),
        Said(true, "ipv6: true"),
        Said(true, "log-level: debug"),
        Rules(Rule(0, Some, "slow"), Rule(1, Some, "Empty"), Rule(2, AllUdp, "REJECT", switchedOff: true), Rule(3, Final, "slow")),
        Proxies(Direct, Refusal, StandIn, Exit("tokyo"), Exit("slow", udp: false), Group("Empty", "COMPATIBLE", true, "COMPATIBLE")));
}
