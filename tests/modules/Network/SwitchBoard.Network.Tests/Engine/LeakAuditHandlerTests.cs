using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using static SwitchBoard.Network.Tests.Engine.Running;

namespace SwitchBoard.Network.Tests.Engine;

public sealed class LeakAuditHandlerTests
{
    private sealed class Engine(Result<RunningEngine, Error> reading) : IEngineGateway
    {
        public int Read { get; private set; }

        public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException("The leak audit does not ask for the status.");

        public Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken)
        {
            Read++;
            return Task.FromResult(reading);
        }
    }

    private sealed class Machine(MachineIpv6 ipv6) : IMachineAddresses
    {
        public int Read { get; private set; }

        public Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken)
        {
            Read++;
            return Task.FromResult(ipv6);
        }
    }

    /// <summary>The auditor as the module wires it: one reading of the engine and one of this Mac for each audit it makes.</summary>
    private static LeakAuditor Auditor(Engine engine, Machine machine) =>
        new(cancellation => LeakAuditor.MakeAsync(engine, machine, cancellation), new FakeTimeProvider());

    private static async Task<Result<LeakAuditDto, Error>> Ask(Engine engine, Machine machine, bool withEngineDetail = true)
    {
        using var auditor = Auditor(engine, machine);
        return await GetLeakAuditHandler.Handle(new GetLeakAudit(withEngineDetail), auditor, CancellationToken.None);
    }

    /// <summary>An engine that is passed over by UDP, has a rule switched off, and is open to other machines, each said in both tellings.</summary>
    private static RunningEngine WithDetail { get; } = Good with
    {
        Rules = Rules(
            new RunningRule(0, RuleReach.SomeConnections, Name("slow"), false, EngineWords.Of("rules[0]: SrcIPCIDR,192.168.7.23/32,slow", "rules[0]: SrcIPCIDR,slow")),
            new RunningRule(1, RuleReach.SomeConnections, Name("slow"), true, EngineWords.Of("rules[1]: ProcessPath,/Users/carol/made-up,slow, disabled", "rules[1]: ProcessPath,slow, disabled")),
            new RunningRule(2, RuleReach.Everything, Name("slow"), false, Words("rules[2]: Match,slow"))),
        Proxies = Proxies(Direct, Exit("slow", udp: false)),
        Tunnel = Good.Tunnel with { HasIpv6Address = Told<bool>.Of(true, EngineWords.Of("tun.inet6-address: fd5e:71c2:9a40::7/126", "tun.inet6-address: 1 prefix")) },
        Inbound = Good.Inbound with
        {
            OtherMachinesMayConnect = Told<bool>.Of(true, EngineWords.Of("allow-lan: true, bind-address: 192.168.7.1", "allow-lan: true, bind-address: another address")),
            EveryOtherMachineAuthenticates = Told<bool>.Not(LeakNotToldReason.NotUnderstood, EngineWords.Of("authentication: 1 user, skip-auth-prefixes: not a list", "authentication: 1 user, skip-auth-prefixes: not a list")),
        },
    };

    private static string Everything(LeakAuditDto audit) => string.Join(
        '\n',
        [
            audit.EngineVersion,
            .. audit.Findings.SelectMany(finding => new[] { finding.Seen, finding.EngineSays, finding.Means }),
            .. audit.InOrder.SelectMany(inOrder => new[] { inOrder.Seen, inOrder.EngineSays }),
            .. audit.CannotBeTold.SelectMany(notTold => new[] { notTold.Because, notTold.EngineSays }),
        ]);

    // SECURITY INVARIANT: the engine's own detail is in the answer only when the message says the asker may see
    // it. Without that the answer has the plain telling of every value, in each of its three lists.
    [Fact]
    public async Task Without_the_engines_own_detail_the_answer_has_the_plain_telling_of_every_value()
    {
        var plain = (await Ask(new Engine(WithDetail), new Machine(MachineIpv6.NoGlobalAddress), withEngineDetail: false)).Value;

        Assert.Equal(
            "mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0; allow-lan: true, bind-address: another address; authentication: 1 user, skip-auth-prefixes: not a list",
            Assert.Single(plain.Findings, finding => finding.Check == LeakCheck.InboundPorts).EngineSays);
        Assert.Equal("rules[0]: SrcIPCIDR,slow; rules[2]: Match,slow; proxies.slow: WireGuard, udp: False", Assert.Single(plain.Findings, finding => finding.Check == LeakCheck.Udp).EngineSays);
        Assert.Equal("rules[1]: ProcessPath,slow, disabled", Assert.Single(plain.Findings, finding => finding.Check == LeakCheck.RulesInForce).EngineSays);
        Assert.Equal("ipv6: true; tun.inet6-address: 1 prefix", Assert.Single(plain.InOrder, inOrder => inOrder.Check == LeakCheck.Ipv6).EngineSays);
        Assert.All(new[] { "192.168", "/Users", "carol", "fd5e", "made-up" }, detail => Assert.DoesNotContain(detail, Everything(plain), StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_the_engines_own_detail_the_answer_has_what_a_rule_matches_and_the_addresses()
    {
        var inDetail = (await Ask(new Engine(WithDetail), new Machine(MachineIpv6.NoGlobalAddress), withEngineDetail: true)).Value;

        Assert.EndsWith("allow-lan: true, bind-address: 192.168.7.1; authentication: 1 user, skip-auth-prefixes: not a list", Assert.Single(inDetail.Findings, finding => finding.Check == LeakCheck.InboundPorts).EngineSays, StringComparison.Ordinal);
        Assert.Equal("rules[0]: SrcIPCIDR,192.168.7.23/32,slow; rules[2]: Match,slow; proxies.slow: WireGuard, udp: False", Assert.Single(inDetail.Findings, finding => finding.Check == LeakCheck.Udp).EngineSays);
        Assert.Equal("rules[1]: ProcessPath,/Users/carol/made-up,slow, disabled", Assert.Single(inDetail.Findings, finding => finding.Check == LeakCheck.RulesInForce).EngineSays);
        Assert.Equal("ipv6: true; tun.inet6-address: fd5e:71c2:9a40::7/126", Assert.Single(inDetail.InOrder, inOrder => inOrder.Check == LeakCheck.Ipv6).EngineSays);
    }

    // Both tellings are of one audit: what was found, what is in order, and what was seen are the same.
    [Fact]
    public async Task The_two_tellings_differ_in_the_engines_words_and_in_nothing_else()
    {
        var plain = (await Ask(new Engine(WithDetail), new Machine(MachineIpv6.GlobalAddressOn("en0")), withEngineDetail: false)).Value;
        var inDetail = (await Ask(new Engine(WithDetail), new Machine(MachineIpv6.GlobalAddressOn("en0")), withEngineDetail: true)).Value;

        Assert.Equal(inDetail.EngineVersion, plain.EngineVersion);
        Assert.Equal(inDetail.Findings.Select(finding => (finding.Kind, finding.Check, finding.Severity, finding.Seen, finding.Means)), plain.Findings.Select(finding => (finding.Kind, finding.Check, finding.Severity, finding.Seen, finding.Means)));
        Assert.Equal(inDetail.InOrder.Select(inOrder => (inOrder.Check, inOrder.Seen)), plain.InOrder.Select(inOrder => (inOrder.Check, inOrder.Seen)));
        Assert.Equal(inDetail.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason, notTold.Because)), plain.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason, notTold.Because)));
    }

    // SECURITY INVARIANT: a message that does not say the asker may see the engine's own detail gets none.
    [Fact]
    public async Task The_engines_own_detail_is_not_in_the_answer_unless_the_message_says_so()
    {
        Assert.False(new GetLeakAudit().WithEngineDetail);

        using var auditor = Auditor(new Engine(WithDetail), new Machine(MachineIpv6.NoGlobalAddress));
        var unsaid = (await GetLeakAuditHandler.Handle(new GetLeakAudit(), auditor, CancellationToken.None)).Value;

        Assert.DoesNotContain("192.168", Everything(unsaid), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_audit_is_made_from_one_reading_of_the_engine_and_one_of_this_mac()
    {
        var engine = new Engine(Good);
        var machine = new Machine(MachineIpv6.NoGlobalAddress);

        var audit = (await Ask(engine, machine)).Value;

        Assert.Equal((1, 1), (engine.Read, machine.Read));
        Assert.Equal("1.19.31", audit.EngineVersion);
        Assert.Empty(audit.Findings);
        Assert.Equal(11, audit.InOrder.Count);
        Assert.Equal([LeakCheck.Listeners, LeakCheck.Dns], audit.CannotBeTold.Select(notTold => notTold.Check));
    }

    [Fact]
    public async Task Every_check_is_in_exactly_one_of_the_three_lists_with_what_was_seen_and_the_engines_own_value()
    {
        var leaky = Good with
        {
            Mode = Said(RoutingMode.Global, "mode: global"),
            DebugLogLevel = Said(true, "log-level: debug"),
            Inbound = Good.Inbound with { OtherMachinesMayConnect = NotSaid<bool>(LeakNotToldReason.NotUnderstood, "allow-lan: not true or false") },
        };

        var audit = (await Ask(new Engine(leaky), new Machine(MachineIpv6.NotRead))).Value;

        var said = audit.Findings.Select(finding => finding.Check)
            .Concat(audit.InOrder.Select(inOrder => inOrder.Check))
            .Concat(audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.Equal(Enum.GetValues<LeakCheck>(), said.Order());

        // What is a leak now comes first.
        Assert.Equal(
            [
                new LeakFindingDto(
                    LeakFindingKind.RulesNotApplied,
                    LeakCheck.RoutingMode,
                    LeakSeverity.Now,
                    "The routing mode is Global.",
                    "mode: global",
                    LeakRules.Means(LeakFindingKind.RulesNotApplied)),
                new LeakFindingDto(
                    LeakFindingKind.DebugLogLevel,
                    LeakCheck.LogLevel,
                    LeakSeverity.WorthKnowing,
                    "The engine's log level is debug.",
                    "log-level: debug",
                    LeakRules.Means(LeakFindingKind.DebugLogLevel)),
            ],
            audit.Findings);

        var ports = Assert.Single(audit.CannotBeTold, notTold => notTold.Check == LeakCheck.InboundPorts);
        Assert.Equal((LeakNotToldReason.NotUnderstood, "allow-lan: not true or false"), (ports.Reason, ports.EngineSays));
        Assert.Contains(audit.CannotBeTold, notTold => notTold is { Check: LeakCheck.Udp, Reason: LeakNotToldReason.DoesNotApply });
        Assert.Contains(audit.InOrder, inOrder => inOrder is { Check: LeakCheck.Tunnel, EngineSays: "tun.enable: true; tun.auto-route: true" });
    }

    [Fact]
    public async Task What_this_mac_has_decides_whether_ipv6_around_the_tunnel_is_a_leak_now()
    {
        var withoutIpv6 = Good with { Ipv6 = Said(false, "ipv6: false"), Tunnel = Good.Tunnel with { HasIpv6Address = Said(false, "tun.inet6-address: absent") } };

        var leaking = (await Ask(new Engine(withoutIpv6), new Machine(MachineIpv6.GlobalAddressOn("en0")))).Value;
        var notNow = (await Ask(new Engine(withoutIpv6), new Machine(MachineIpv6.NoGlobalAddress))).Value;
        var notRead = (await Ask(new Engine(withoutIpv6), new Machine(MachineIpv6.NotRead))).Value;

        Assert.Equal((LeakFindingKind.Ipv6AroundTunnel, LeakSeverity.Now), (leaking.Findings[0].Kind, leaking.Findings[0].Severity));
        Assert.Contains("on en0", leaking.Findings[0].Seen, StringComparison.Ordinal);
        Assert.Equal((LeakFindingKind.Ipv6NotCarried, LeakSeverity.WorthKnowing), (notNow.Findings[0].Kind, notNow.Findings[0].Severity));
        Assert.Contains("could not be read", Assert.Single(notRead.Findings).Seen, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: one audit is made for those who ask at once and those who ask right after, whatever
    // each of them may see: the engine is read once, and each is told that one audit in their own telling.
    [Fact]
    public async Task An_observer_and_an_administrator_who_ask_together_share_one_reading_and_are_each_told_it_in_their_own_telling()
    {
        var engine = new Engine(WithDetail);
        var machine = new Machine(MachineIpv6.NoGlobalAddress);
        using var auditor = Auditor(engine, machine);

        var asked = await Task.WhenAll(Enumerable.Range(0, 32).Select(asker =>
            GetLeakAuditHandler.Handle(new GetLeakAudit(WithEngineDetail: asker % 2 == 0), auditor, CancellationToken.None)));

        Assert.Equal((1, 1), (engine.Read, machine.Read));
        Assert.All(asked.Where((_, asker) => asker % 2 == 0), audit => Assert.Contains("192.168.7.1", Everything(audit.Value), StringComparison.Ordinal));
        Assert.All(asked.Where((_, asker) => asker % 2 == 1), audit => Assert.DoesNotContain("192.168", Everything(audit.Value), StringComparison.Ordinal));
    }

    // An engine that does not answer is said as that. It is not an audit with nothing found.
    [Fact]
    public async Task An_engine_that_does_not_answer_is_unavailable_and_this_mac_is_not_asked()
    {
        var unavailable = new EngineUnavailableError("The engine's controller could not be reached.");
        var machine = new Machine(MachineIpv6.NoGlobalAddress);

        var answer = await Ask(new Engine(unavailable), machine);

        Assert.True(answer.IsFailure);
        Assert.Equal(unavailable, answer.Error);
        Assert.Equal(0, machine.Read);
    }

    // An engine that answered and said nothing readable is an audit, and nothing in it is in order.
    [Fact]
    public async Task An_engine_whose_answers_could_not_be_read_is_an_audit_in_which_nothing_is_in_order()
    {
        var audit = (await Ask(new Engine(Silent(LeakNotToldReason.NotUnderstood)), new Machine(MachineIpv6.NotRead))).Value;

        Assert.Empty(audit.Findings);
        Assert.Empty(audit.InOrder);
        Assert.Equal(Enum.GetValues<LeakCheck>(), audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.Equal("unknown", audit.EngineVersion);
    }
}
