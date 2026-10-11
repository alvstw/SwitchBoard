using System.Net;
using Microsoft.AspNetCore.Mvc;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using static SwitchBoard.Daemon.Tests.FakeEngine;

namespace SwitchBoard.Daemon.Tests;

public sealed class LeakAuditEndpointTests : IClassFixture<DaemonFactory>
{
    private const string Route = "/v1/network/leaks";

    /// <summary>How long an audit that was made is handed again to whoever asks. The daemon's own value is held where it is named.</summary>
    private static readonly TimeSpan HandedAgainFor = TimeSpan.FromSeconds(3);

    // One daemon for all of these: they only read it. What a test changes is what the fake engine and the fake
    // machine say of themselves, and that is put back here before each test.
    private readonly DaemonFactory _factory;

    public LeakAuditEndpointTests(DaemonFactory factory)
    {
        _factory = factory;
        factory.Engine.Running = InOrder;
        factory.Engine.Unavailable = false;
        factory.Machine.Ipv6 = MachineIpv6.NoGlobalAddress;

        // An audit that the test before this one had made is handed again for a while. Each test begins after
        // that, so that what it is told is an audit of the engine as the test set it.
        factory.Time.Advance(HandedAgainFor);
    }

    [Fact]
    public async Task The_leak_audit_is_for_those_who_may_observe()
    {
        using var nobody = _factory.CreateClient();
        using var controls = await _factory.CreateClientAsync(AccessPermissions.Control);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);
        using var both = await _factory.CreateClientAsync(AccessPermissions.Control | AccessPermissions.Administer);
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        var before = _factory.Engine.RunningReads;

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await administers.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await both.GetAsync(Route)).StatusCode);

        // Who may not ask does not make the daemon ask the engine either.
        Assert.Equal(before, _factory.Engine.RunningReads);
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync(Route)).StatusCode);
        Assert.Equal(before + 1, _factory.Engine.RunningReads);
    }

    [Fact]
    public async Task An_engine_in_order_answers_with_no_finding_what_is_in_order_and_what_could_not_be_told()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        var audit = await response.ReadAsync<LeakAuditDto>();
        Assert.Equal("v1.19.31", audit.EngineVersion);
        Assert.Empty(audit.Findings);
        Assert.Equal(
            [
                LeakCheck.RoutingMode, LeakCheck.Tunnel, LeakCheck.InboundPorts, LeakCheck.InboundServers, LeakCheck.Ipv6, LeakCheck.Udp,
                LeakCheck.IcmpEcho, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch, LeakCheck.RulesInForce, LeakCheck.LogLevel,
            ],
            audit.InOrder.Select(inOrder => inOrder.Check));
        Assert.Equal(new LeakCheckInOrderDto(LeakCheck.Tunnel, "The tunnel is on, and the engine sets this Mac's routes to it.", "tun.enable: true; tun.auto-route: true"), audit.InOrder[1]);

        // An audit never looks like it saw everything: what only the configuration shows is said every time.
        Assert.Equal([LeakCheck.Listeners, LeakCheck.Dns], audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(audit.CannotBeTold, notTold => Assert.Equal(LeakNotToldReason.OnlyInConfiguration, notTold.Reason));

        // Names, not numbers, and the three lists by their names: a person and a program read the same answer.
        var body = await response.Content.ReadAsStringAsync();
        Assert.StartsWith("{\"engineVersion\":\"v1.19.31\",\"findings\":[],\"inOrder\":[{\"check\":\"RoutingMode\",\"seen\":", body, StringComparison.Ordinal);
        Assert.Contains("\"cannotBeTold\":[{\"check\":\"Listeners\",\"reason\":\"OnlyInConfiguration\",\"because\":", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task What_is_found_comes_with_its_kind_how_much_it_matters_what_was_seen_the_engines_own_value_and_what_it_means()
    {
        _factory.Engine.Running = InOrder with
        {
            Mode = Said(RoutingMode.Global, "mode: global"),
            Ipv6 = Said(false, "ipv6: false"),
            Tunnel = InOrder.Tunnel with { HasIpv6Address = Said(false, "tun.inet6-address: absent") },
            DebugLogLevel = Said(true, "log-level: debug"),
            Inbound = InOrder.Inbound with { OtherMachinesMayConnect = Told<bool>.Not(LeakNotToldReason.NotUnderstood, EngineWords.ForAll("allow-lan: not true or false")) },
        };
        _factory.Machine.Ipv6 = MachineIpv6.GlobalAddressOn("en0");
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        var machineReads = _factory.Machine.Reads;

        var response = await client.GetAsync(Route);

        var audit = await response.ReadAsync<LeakAuditDto>();
        Assert.Equal(
            [
                (LeakFindingKind.RulesNotApplied, LeakCheck.RoutingMode, LeakSeverity.Now, "The routing mode is Global.", "mode: global"),
                (LeakFindingKind.Ipv6AroundTunnel, LeakCheck.Ipv6, LeakSeverity.Now, "The tunnel carries no IPv6: the engine's IPv6 is off. This Mac has a global IPv6 address on en0.", "ipv6: false; tun.inet6-address: absent"),
                (LeakFindingKind.DebugLogLevel, LeakCheck.LogLevel, LeakSeverity.WorthKnowing, "The engine's log level is debug.", "log-level: debug"),
            ],
            audit.Findings.Select(finding => (finding.Kind, finding.Check, finding.Severity, finding.Seen, finding.EngineSays)));
        Assert.All(audit.Findings, finding => Assert.True(finding.Means.Length > 40));
        Assert.Equal(machineReads + 1, _factory.Machine.Reads);

        // What could not be read is in the third list, with why, and in no other.
        var ports = Assert.Single(audit.CannotBeTold, notTold => notTold.Check == LeakCheck.InboundPorts);
        Assert.Equal((LeakNotToldReason.NotUnderstood, "allow-lan: not true or false"), (ports.Reason, ports.EngineSays));
        Assert.Contains(audit.CannotBeTold, notTold => notTold is { Check: LeakCheck.Udp, Reason: LeakNotToldReason.DoesNotApply });
        Assert.DoesNotContain(audit.InOrder, inOrder => inOrder.Check is LeakCheck.InboundPorts or LeakCheck.Udp or LeakCheck.RoutingMode);

        // Every check is in exactly one of the three lists.
        var said = audit.Findings.Select(finding => finding.Check)
            .Concat(audit.InOrder.Select(inOrder => inOrder.Check))
            .Concat(audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.Equal(Enum.GetValues<LeakCheck>(), said.Order());

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("{\"kind\":\"RulesNotApplied\",\"check\":\"RoutingMode\",\"severity\":\"Now\",\"seen\":\"The routing mode is Global.\",\"engineSays\":\"mode: global\",\"means\":", body, StringComparison.Ordinal);
        Assert.Contains("\"severity\":\"WorthKnowing\"", body, StringComparison.Ordinal);
    }

    /// <summary>An engine with something found, each value of the engine's said in its own detail and plainly.</summary>
    private static RunningEngine WithDetail { get; } = InOrder with
    {
        Rules = Said<IReadOnlyList<RunningRule>>(
            [
                new RunningRule(0, RuleReach.SomeConnections, ProxyName.Create("Exit").Value, true, EngineWords.Of("rules[0]: SrcIPCIDR,192.168.7.23/32,Exit, disabled", "rules[0]: SrcIPCIDR,Exit, disabled")),
                new RunningRule(1, RuleReach.SomeConnections, ProxyName.Create("Exit").Value, true, EngineWords.Of("rules[1]: ProcessPath,/Users/carol/made-up,Exit, disabled", "rules[1]: ProcessPath,Exit, disabled")),
                new RunningRule(2, RuleReach.Everything, ProxyName.Create("Exit").Value, false, EngineWords.ForAll("rules[2]: Match,Exit")),
            ],
            "rules: 3"),
        Tunnel = InOrder.Tunnel with { HasIpv6Address = Told<bool>.Of(true, EngineWords.Of("tun.inet6-address: fd5e:71c2:9a40::7/126", "tun.inet6-address: 1 prefix")) },
        Inbound = InOrder.Inbound with
        {
            OtherMachinesMayConnect = Told<bool>.Of(true, EngineWords.Of("allow-lan: true, bind-address: 192.168.7.1, lan-allowed-ips: 192.168.7.0/24", "allow-lan: true, bind-address: another address, lan-allowed-ips: 1 prefix")),
            EveryOtherMachineAuthenticates = Told<bool>.Of(false, EngineWords.Of("authentication: 2 users, skip-auth-prefixes: 192.168.7.0/24", "authentication: 2 users, skip-auth-prefixes: 1 prefix")),
        },
    };

    // SECURITY INVARIANT: what a rule matches, and the addresses and prefixes in the engine's settings, are shown
    // only to a caller that holds Administer. A caller that may observe is shown a rule by its kind and the
    // proxy it names, and an address by what it is, in every part of the answer.
    [Fact]
    public async Task A_caller_that_may_only_observe_is_shown_no_address_no_prefix_and_nothing_a_rule_matches()
    {
        _factory.Engine.Running = WithDetail;
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var alsoControls = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control);

        foreach (var client in new[] { observes, alsoControls })
        {
            var response = await client.GetAsync(Route);

            var audit = await response.ReadAsync<LeakAuditDto>();
            Assert.Equal(
                [
                    (LeakCheck.InboundPorts, "mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0; allow-lan: true, bind-address: another address, lan-allowed-ips: 1 prefix; authentication: 2 users, skip-auth-prefixes: 1 prefix"),
                    (LeakCheck.RulesInForce, "rules[0]: SrcIPCIDR,Exit, disabled; rules[1]: ProcessPath,Exit, disabled"),
                ],
                audit.Findings.Select(finding => (finding.Check, finding.EngineSays)));
            Assert.Equal("ipv6: true; tun.inet6-address: 1 prefix", Assert.Single(audit.InOrder, inOrder => inOrder.Check == LeakCheck.Ipv6).EngineSays);

            var body = await response.Content.ReadAsStringAsync();
            Assert.All(new[] { "192.168", "/Users", "carol", "fd5e", "made-up" }, detail => Assert.DoesNotContain(detail, body, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task A_caller_that_administers_is_shown_the_engines_own_detail()
    {
        _factory.Engine.Running = WithDetail;
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        var audit = await (await administers.GetAsync(Route)).ReadAsync<LeakAuditDto>();

        Assert.Equal(
            [
                (LeakCheck.InboundPorts, "mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0; allow-lan: true, bind-address: 192.168.7.1, lan-allowed-ips: 192.168.7.0/24; authentication: 2 users, skip-auth-prefixes: 192.168.7.0/24"),
                (LeakCheck.RulesInForce, "rules[0]: SrcIPCIDR,192.168.7.23/32,Exit, disabled; rules[1]: ProcessPath,/Users/carol/made-up,Exit, disabled"),
            ],
            audit.Findings.Select(finding => (finding.Check, finding.EngineSays)));
        Assert.Equal("ipv6: true; tun.inet6-address: fd5e:71c2:9a40::7/126", Assert.Single(audit.InOrder, inOrder => inOrder.Check == LeakCheck.Ipv6).EngineSays);
    }

    // SECURITY INVARIANT: nothing in a request can ask for the engine's own detail. It goes by the token alone.
    [Theory]
    [InlineData("/v1/network/leaks?WithEngineDetail=true&withEngineDetail=true&engineDetail=true&administer=true")]
    [InlineData("/v1/network/leaks?withEngineDetail=1")]
    public async Task Nothing_in_a_request_can_ask_for_the_engines_own_detail(string asked)
    {
        _factory.Engine.Running = WithDetail;
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var request = new HttpRequestMessage(HttpMethod.Get, asked);
        request.Headers.TryAddWithoutValidation("X-With-Engine-Detail", "true");

        var body = await (await observes.SendAsync(request)).Content.ReadAsStringAsync();

        Assert.Contains("bind-address: another address", body, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168", body, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: an engine that does not answer is said as that. It is never an audit with nothing in
    // it, which would read as nothing found.
    [Fact]
    public async Task An_engine_that_does_not_answer_is_unavailable_and_not_an_audit_with_nothing_found()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        var machineReads = _factory.Machine.Reads;
        _factory.Engine.Unavailable = true;

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.ReadAsync<ProblemDetails>();
        Assert.Equal(("The engine is unavailable.", "The engine's controller could not be reached.", 503), (problem.Title, problem.Detail, problem.Status));
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("findings", body, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Exception", body, StringComparison.Ordinal);

        // This Mac is not asked about when the engine could not be.
        Assert.Equal(machineReads, _factory.Machine.Reads);
    }

    // An engine that answered, and of whose answers nothing could be read, is not an error and not all clear.
    [Fact]
    public async Task An_engine_whose_answers_could_not_be_read_is_an_audit_in_which_nothing_is_in_order()
    {
        static Told<T> Not<T>() => Told<T>.Not(LeakNotToldReason.NotUnderstood, EngineWords.ForAll("not what SwitchBoard expected"));
        _factory.Engine.Running = new RunningEngine(
            "unknown",
            Not<RoutingMode>(),
            new RunningTunnel(Not<bool>(), Not<bool>(), Not<bool>(), Not<bool>()),
            new RunningInbound(Not<IReadOnlyList<int>>(), Not<bool>(), Not<bool>(), Not<IReadOnlyList<string>>()),
            Not<bool>(),
            Not<bool>(),
            Not<IReadOnlyList<RunningRule>>(),
            Not<RunningProxies>());
        _factory.Machine.Ipv6 = MachineIpv6.NotRead;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var audit = await response.ReadAsync<LeakAuditDto>();
        Assert.Empty(audit.Findings);
        Assert.Empty(audit.InOrder);
        Assert.Equal(Enum.GetValues<LeakCheck>(), audit.CannotBeTold.Select(notTold => notTold.Check));
    }

    // It reads. Nothing is selected, nothing is audited as a control action, and it is asked only when someone asks.
    [Fact]
    public async Task Asking_for_the_audit_changes_nothing_and_the_engine_is_read_only_because_someone_asked()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        var before = _factory.Engine.RunningReads;

        // Time passing asks nothing: there is no timer behind the audit.
        _factory.Time.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(before, _factory.Engine.RunningReads);

        await client.GetAsync(Route);
        _factory.Time.Advance(TimeSpan.FromMinutes(10));

        Assert.Equal(before + 1, _factory.Engine.RunningReads);
        Assert.Empty(_factory.Engine.Applied);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.DoesNotContain(audit.Entries, entry => entry.Action != ControlActionKind.IssueAccessToken);
    }

    // SECURITY INVARIANT: a caller that may observe cannot have the engine read as often as it asks. One audit
    // is under way at a time, whoever asks meanwhile shares it, and one that was just made is handed again for
    // three seconds and no longer.
    [Fact]
    public async Task However_often_the_audit_is_asked_for_the_engine_is_read_once_at_a_time_and_then_not_again_for_three_seconds()
    {
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        var (engineBefore, machineBefore) = (_factory.Engine.RunningReads, _factory.Machine.Reads);

        var together = await Task.WhenAll(Enumerable.Range(0, 48).Select(asker => (asker % 2 == 0 ? observes : administers).GetAsync(Route)));

        Assert.All(together, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
        Assert.Equal((engineBefore + 1, machineBefore + 1), (_factory.Engine.RunningReads, _factory.Machine.Reads));

        // Right after, and until the three seconds are over, the same audit is handed again.
        _factory.Time.Advance(HandedAgainFor - TimeSpan.FromMilliseconds(1));
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync(Route)).StatusCode);
        Assert.Equal(engineBefore + 1, _factory.Engine.RunningReads);

        // And never longer: after them the engine is read again, and what it says now is what is answered.
        _factory.Time.Advance(TimeSpan.FromMilliseconds(1));
        _factory.Engine.Running = InOrder with { DebugLogLevel = Said(true, "log-level: debug") };
        var later = await (await observes.GetAsync(Route)).ReadAsync<LeakAuditDto>();

        Assert.Equal(engineBefore + 2, _factory.Engine.RunningReads);
        Assert.Equal([LeakFindingKind.DebugLogLevel], later.Findings.Select(finding => finding.Kind));
    }

    // An engine that does not answer is not asked again by everyone who asks in the same three seconds.
    [Fact]
    public async Task An_engine_that_does_not_answer_is_not_asked_again_by_each_caller_who_asks_right_after()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        _factory.Engine.Unavailable = true;
        var before = _factory.Engine.RunningReads;

        var answers = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => client.GetAsync(Route)));

        Assert.All(answers, response => Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode));
        Assert.Equal(before + 1, _factory.Engine.RunningReads);

        _factory.Engine.Unavailable = false;
        _factory.Time.Advance(HandedAgainFor);

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync(Route)).StatusCode);
        Assert.Equal(before + 2, _factory.Engine.RunningReads);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task The_audit_can_only_be_read(string method)
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer);
        using var request = new HttpRequestMessage(new HttpMethod(method), Route);
        var before = _factory.Engine.RunningReads;

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(before, _factory.Engine.RunningReads);
    }
}
