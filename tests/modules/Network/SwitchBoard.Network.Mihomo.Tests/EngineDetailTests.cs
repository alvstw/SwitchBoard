using System.Buffers;
using System.Text;
using System.Text.Json.Nodes;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo.Payloads;
using static SwitchBoard.Network.Mihomo.Tests.EngineAnswers;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// The engine's own detail: what a rule matches, and the addresses and prefixes in the engine's settings. The
/// translator tells each of the engine's values twice, in that detail for an administrator and plainly for
/// whoever may only observe. A key, a password, and a user name are in neither telling.
/// </summary>
public sealed class EngineDetailTests
{
    private static RunningEngine Read(string settings = Configs, string rules = Rules, string proxies = Proxies)
    {
        static ReadOnlySequence<byte> Sent(string answer) => new(Encoding.UTF8.GetBytes(answer));

        var read = MihomoTranslator.ToRunningEngine(new VersionPayload { Version = "v1.19.31" }, Sent(settings), Sent(rules), Sent(proxies));
        return read.IsSuccess ? read.Value : throw new Xunit.Sdk.XunitException($"The answers were not read: {read.Error.Message}");
    }

    private static string WithSettings(Action<JsonObject> change)
    {
        var root = JsonNode.Parse(Configs)!.AsObject();
        change(root);
        return root.ToJsonString();
    }

    private static string WithRules(params JsonObject[] rules) => new JsonObject { ["rules"] = new JsonArray([.. rules]) }.ToJsonString();

    private static EngineWords RuleSays(string type, string payload, string proxy, bool disabled = false)
    {
        var rules = Read(rules: WithRules(Rule(type, payload, proxy, disabled))).Rules;
        return rules.TryGet(out var read) ? Assert.Single(read).EngineSays : throw new Xunit.Sdk.XunitException($"The rule was not read: {rules.EngineSays.InDetail}");
    }

    // ---- a rule ----------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: what a rule matches is the engine's own detail: an address, a path, a name. Whoever may
    // only observe is shown a rule by its index, its kind, and the proxy it names. The payload is shown to them
    // only where it is the kind's own word and can hold nothing else: nothing for a final match, and the network
    // for a rule that goes by the network.
    [Theory]
    [InlineData("DomainSuffix", "intranet.made-up.example", "Work", "DomainSuffix,intranet.made-up.example,Work", "DomainSuffix,Work")]
    [InlineData("SrcIPCIDR", "192.168.7.23/32", "Exit", "SrcIPCIDR,192.168.7.23/32,Exit", "SrcIPCIDR,Exit")]
    [InlineData("IPCIDR", "10.9.8.0/24", "DIRECT", "IPCIDR,10.9.8.0/24,DIRECT", "IPCIDR,DIRECT")]
    [InlineData("ProcessPath", "/Users/carol/Applications/Made Up.app/Contents/MacOS/made-up", "Exit", "ProcessPath,/Users/carol/Applications/Made Up.app/Contents/MacOS/made-up,Exit", "ProcessPath,Exit")]
    [InlineData("ProcessName", "made-up-daemon", "Exit", "ProcessName,made-up-daemon,Exit", "ProcessName,Exit")]
    [InlineData("InName", "made-up-inbound", "Exit", "InName,made-up-inbound,Exit", "InName,Exit")]
    [InlineData("Uid", "501", "Exit", "Uid,501,Exit", "Uid,Exit")]
    [InlineData("RuleSet", "private-ranges", "DIRECT", "RuleSet,private-ranges,DIRECT", "RuleSet,DIRECT")]
    [InlineData("AND", "((Network,udp) && (DstPort,443))", "REJECT", "AND,((Network,udp) && (DstPort,443)),REJECT", "AND,REJECT")]
    [InlineData("SubRules", "(Network,udp)", "games", "SubRules,(Network,udp),games", "SubRules,games")]
    [InlineData("QuantumMatch", "192.168.7.23", "Exit", "QuantumMatch,192.168.7.23,Exit", "QuantumMatch,Exit")]
    [InlineData("Match", "", "Exit", "Match,Exit", "Match,Exit")]
    [InlineData("Network", "udp", "REJECT", "Network,udp,REJECT", "Network,udp,REJECT")]
    [InlineData("Network", "TCP", "Exit", "Network,TCP,Exit", "Network,TCP,Exit")]

    // A payload the engine does not write for the kind is not the kind's own word, and is not shown either.
    [InlineData("Network", "/Users/carol/made-up", "Exit", "Network,/Users/carol/made-up,Exit", "Network,Exit")]
    [InlineData("Match", "192.168.7.23/32", "Exit", "Match,192.168.7.23/32,Exit", "Match,Exit")]
    public void A_rule_is_told_with_what_it_matches_to_an_administrator_and_by_its_kind_and_its_proxy_to_an_observer(string type, string payload, string proxy, string inDetail, string plainly)
    {
        var says = RuleSays(type, payload, proxy);
        var switchedOff = RuleSays(type, payload, proxy, disabled: true);

        Assert.Equal(($"rules[0]: {inDetail}", $"rules[0]: {plainly}"), (says.InDetail, says.Plainly));
        Assert.Equal(($"rules[0]: {inDetail}, disabled", $"rules[0]: {plainly}, disabled"), (switchedOff.InDetail, switchedOff.Plainly));
    }

    // SECURITY INVARIANT: a user name is shown to nobody. rules/common/in_user.go: the payload of an InUser rule
    // is the names of the inbound users, which "authentication" only counts. They are counted here too, for an
    // administrator, and a rule that names them inside another, as AND, OR, NOT, and sub-rules do, shows no
    // payload at all.
    [Theory]
    [InlineData("InUser", "alice-the-inbound-user", "InUser,1 user,Exit")]
    [InlineData("InUser", "alice-the-inbound-user/bob-the-other-user", "InUser,2 users,Exit")]
    [InlineData("AND", "((InUser,alice-the-inbound-user) && (DstPort,443))", "AND,user names not shown,Exit")]
    [InlineData("OR", "((InUser,alice-the-inbound-user/bob-the-other-user) || (Network,udp))", "OR,user names not shown,Exit")]
    [InlineData("NOT", "(!(InUser,alice-the-inbound-user))", "NOT,user names not shown,Exit")]
    [InlineData("SubRules", "(IN-USER,alice-the-inbound-user)", "SubRules,user names not shown,Exit")]
    [InlineData("SubRules", "(in-user,bob-the-other-user)", "SubRules,user names not shown,Exit")]
    [InlineData("QuantumMatch", "inuser=alice-the-inbound-user", "QuantumMatch,user names not shown,Exit")]
    [InlineData("IN-USER", "alice-the-inbound-user/bob-the-other-user", "IN-USER,2 users,Exit")]
    [InlineData("inuser", "alice-the-inbound-user", "inuser,1 user,Exit")]
    public void The_users_a_rule_names_are_shown_to_nobody(string type, string payload, string inDetail)
    {
        var says = RuleSays(type, payload, "Exit");

        Assert.Equal(($"rules[0]: {inDetail}", $"rules[0]: {type},Exit"), (says.InDetail, says.Plainly));
        Assert.DoesNotContain("alice", says.InDetail + says.Plainly, StringComparison.Ordinal);
        Assert.DoesNotContain("bob", says.InDetail + says.Plainly, StringComparison.Ordinal);
    }

    [Fact]
    public void What_an_observer_is_shown_of_a_rule_is_text_within_its_bound_like_the_rest()
    {
        var says = RuleSays(new string('K', 200), "192.168.7.23/32", "Exit");

        Assert.Equal("rules[0]: ".Length + MihomoTranslator.MaxShown + "...".Length, says.Plainly.Length);
        Assert.DoesNotContain("192.168", says.Plainly, StringComparison.Ordinal);
    }

    // ---- an address, and a prefix ----------------------------------------------------------------------------

    // SECURITY INVARIANT: an address in the engine's settings is said to an observer by what it is, and never by
    // its value. listener/listener.go, genAddr(): "*" and an empty address are every address.
    [Theory]
    [InlineData("192.168.7.1", "another address")]
    [InlineData("10.9.8.7", "another address")]
    [InlineData("fd5e:71c2:9a40::7", "another address")]
    [InlineData("my-mac.made-up.example", "another address")]
    [InlineData("*", "every address")]
    [InlineData("", "every address")]
    [InlineData("0.0.0.0", "every address")]
    [InlineData("::", "every address")]
    [InlineData("[::]", "every address")]
    [InlineData("127.0.0.1", "this Mac only")]
    [InlineData("127.0.0.2", "this Mac only")]
    [InlineData("localhost", "this Mac only")]
    [InlineData("::1", "this Mac only")]
    [InlineData("[::1]", "this Mac only")]
    public void The_bind_address_is_told_to_an_observer_by_what_it_is(string address, string whatItIs)
    {
        var says = Read(WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["bind-address"] = address;
        })).Inbound.OtherMachinesMayConnect.EngineSays;

        Assert.Equal(($"allow-lan: true, bind-address: {address}", $"allow-lan: true, bind-address: {whatItIs}"), (says.InDetail, says.Plainly));
    }

    [Fact]
    public void The_sources_that_are_let_in_or_refused_are_told_to_an_observer_by_how_many_prefixes_they_are()
    {
        var says = Read(WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["bind-address"] = "192.168.7.1";
            settings["lan-allowed-ips"] = new JsonArray("192.168.7.0/24", "10.9.8.0/24");
            settings["lan-disallowed-ips"] = new JsonArray("192.168.7.99/32");
        })).Inbound.OtherMachinesMayConnect.EngineSays;

        Assert.Equal("allow-lan: true, bind-address: 192.168.7.1, lan-allowed-ips: 192.168.7.0/24, 10.9.8.0/24, lan-disallowed-ips: 192.168.7.99/32", says.InDetail);
        Assert.Equal("allow-lan: true, bind-address: another address, lan-allowed-ips: 2 prefixes, lan-disallowed-ips: 1 prefix", says.Plainly);

        // Every address let in is what the engine does unless told otherwise, and is said to neither.
        var open = Read(WithSettings(settings => settings["allow-lan"] = true)).Inbound.OtherMachinesMayConnect.EngineSays;
        Assert.Equal(("allow-lan: true, bind-address: *", "allow-lan: true, bind-address: every address"), (open.InDetail, open.Plainly));
    }

    [Fact]
    public void The_sources_that_are_let_in_without_a_password_are_told_to_an_observer_by_how_many_prefixes_they_are()
    {
        EngineWords Says(params string[] prefixes) => Read(WithSettings(settings =>
        {
            settings["authentication"] = new JsonArray("alice-the-inbound-user", "bob-the-other-user");
            settings["skip-auth-prefixes"] = new JsonArray([.. prefixes.Select(prefix => (JsonNode?)prefix)]);
        })).Inbound.EveryOtherMachineAuthenticates.EngineSays;

        Assert.Equal(
            ("authentication: 2 users, skip-auth-prefixes: 192.168.7.0/24", "authentication: 2 users, skip-auth-prefixes: 1 prefix"),
            (Says("192.168.7.0/24").InDetail, Says("192.168.7.0/24").Plainly));
        Assert.Equal(
            ("authentication: 2 users, skip-auth-prefixes: 127.0.0.1/32, ::1/128", "authentication: 2 users, skip-auth-prefixes: 2 prefixes"),
            (Says("127.0.0.1/32", "::1/128").InDetail, Says("127.0.0.1/32", "::1/128").Plainly));
        Assert.Equal(("authentication: 2 users", "authentication: 2 users"), (Says().InDetail, Says().Plainly));
    }

    [Fact]
    public void The_tunnels_own_address_is_told_to_an_observer_by_how_many_prefixes_it_is()
    {
        var one = Read().Tunnel.HasIpv6Address.EngineSays;
        var two = Read(WithSettings(settings => settings.Tun()["inet6-address"] = new JsonArray("fd5e:71c2:9a40::7/126", "2001:db8:99::7/64"))).Tunnel.HasIpv6Address.EngineSays;

        Assert.Equal(("tun.inet6-address: fdfe:dcba:9876::1/126", "tun.inet6-address: 1 prefix"), (one.InDetail, one.Plainly));
        Assert.Equal(("tun.inet6-address: fd5e:71c2:9a40::7/126, 2001:db8:99::7/64", "tun.inet6-address: 2 prefixes"), (two.InDetail, two.Plainly));
    }

    // ---- everything at once ---------------------------------------------------------------------------------

    /// <summary>An engine whose answers hold a user name, a private address, a path, or a key wherever one can stand.</summary>
    private static RunningEngine EngineFullOfDetail() => Read(
        WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["bind-address"] = "192.168.7.1";
            settings["lan-allowed-ips"] = new JsonArray("192.168.7.0/24", "10.9.8.0/24");
            settings["lan-disallowed-ips"] = new JsonArray("192.168.7.99/32");
            settings["authentication"] = new JsonArray("alice-the-inbound-user", "bob-the-other-user");
            settings["skip-auth-prefixes"] = new JsonArray("192.168.7.0/24");
            settings["interface-name"] = "en7";
            settings["ss-config"] = "ss://chacha20-ietf-poly1305:made-up-ss-password@192.168.7.1:8388";
            settings["vmess-config"] = "vmess://1:made-up-vmess-id@192.168.7.1:12345";
            settings["tuic-server"] = new JsonObject
            {
                ["enable"] = true,
                ["listen"] = "192.168.7.1:10443",
                ["token"] = new JsonArray("made-up-tuic-token"),
                ["users"] = new JsonObject { ["alice-the-inbound-user"] = "made-up-tuic-password" },
                ["certificate"] = "/Users/carol/made-up/server.crt",
                ["private-key"] = "/Users/carol/made-up/server.key",
            };
            settings.Tun()["inet6-address"] = new JsonArray("fd5e:71c2:9a40::7/126");
            settings.Tun()["route-exclude-address"] = new JsonArray("192.168.7.0/24");
        }),
        WithRules(
            Rule("InUser", "alice-the-inbound-user/bob-the-other-user", "slow"),
            Rule("SrcIPCIDR", "192.168.7.23/32", "slow"),
            Rule("ProcessPath", "/Users/carol/Applications/Made Up.app/Contents/MacOS/made-up", "slow"),
            Rule("IPCIDR", "10.9.8.0/24", "slow", disabled: true),
            Rule("DomainSuffix", "intranet.made-up.example", "slow", disabled: true),
            Rule("AND", "((InUser,alice-the-inbound-user) && (SrcIPCIDR,192.168.7.0/24))", "slow", disabled: true),
            Rule("SubRules", "(IN-USER,bob-the-other-user)", "games"),
            Rule("Network", "udp", "slow"),
            Rule("Match", string.Empty, "slow")),
        new JsonObject
        {
            ["proxies"] = new JsonObject
            {
                ["DIRECT"] = Proxy("DIRECT", "Direct"),
                ["slow"] = Proxy("slow", "Http", udp: false),
            },
        }.ToJsonString());

    /// <summary>Everything a reading and the audit made of it would show, in one telling.</summary>
    private static string EverythingShown(RunningEngine engine, bool withEngineDetail)
    {
        var audit = LeakRules.Audit(engine, MachineIpv6.GlobalAddressOn("en0"));
        IEnumerable<EngineWords> said =
        [
            engine.Mode.EngineSays, engine.Ipv6.EngineSays, engine.DebugLogLevel.EngineSays, engine.Rules.EngineSays, engine.Proxies.EngineSays,
            engine.Tunnel.Enabled.EngineSays, engine.Tunnel.SetsRoutes.EngineSays, engine.Tunnel.HasIpv6Address.EngineSays, engine.Tunnel.ForwardsIcmpEcho.EngineSays,
            engine.Inbound.OpenPorts.EngineSays, engine.Inbound.OtherMachinesMayConnect.EngineSays, engine.Inbound.EveryOtherMachineAuthenticates.EngineSays, engine.Inbound.OtherServers.EngineSays,
            .. engine.Rules.TryGet(out var rules) ? rules.Select(rule => rule.EngineSays) : [],
            .. engine.Proxies.TryGet(out var proxies) ? proxies.ByName.Values.Select(proxy => proxy.EngineSays) : [],
            .. audit.Outcomes.Select(outcome => outcome.EngineSays),
        ];
        IEnumerable<string> words =
        [
            audit.EngineVersion,
            .. said.Select(words => words.For(withEngineDetail)),
            .. audit.Findings.SelectMany(finding => new[] { finding.Seen, finding.Means }),
            .. audit.InOrder.Select(inOrder => inOrder.Seen),
            .. audit.CannotBeTold.Select(notTold => notTold.Because),
        ];

        return string.Join('\n', words);
    }

    // SECURITY INVARIANT: no user name, private address, or path from the engine's answers is in anything an
    // observer is shown: not beside a finding, not beside what is in order, not in what could not be told.
    [Fact]
    public void No_user_name_private_address_or_path_of_the_engines_is_in_anything_an_observer_is_shown()
    {
        var engine = EngineFullOfDetail();
        var audit = LeakRules.Audit(engine, MachineIpv6.GlobalAddressOn("en0"));

        var shown = EverythingShown(engine, withEngineDetail: false);

        // The engine as made up has something to show: rules that are passed over, rules that are switched off,
        // inbound ports open to other machines, and servers of its own.
        Assert.Equal(
            [LeakFindingKind.InboundOpen, LeakFindingKind.UdpCanLeaveDirect, LeakFindingKind.RuleSwitchedOff, LeakFindingKind.InboundServerRunning],
            audit.Findings.Select(finding => finding.Kind));
        Assert.Contains("rules[0]: InUser,slow; rules[1]: SrcIPCIDR,slow; rules[2]: ProcessPath,slow", shown, StringComparison.Ordinal);
        Assert.Contains("rules[3]: IPCIDR,slow, disabled; rules[4]: DomainSuffix,slow, disabled; rules[5]: AND,slow, disabled", shown, StringComparison.Ordinal);
        Assert.Contains("allow-lan: true, bind-address: another address, lan-allowed-ips: 2 prefixes, lan-disallowed-ips: 1 prefix", shown, StringComparison.Ordinal);
        Assert.Contains("authentication: 2 users, skip-auth-prefixes: 1 prefix", shown, StringComparison.Ordinal);
        Assert.Contains("tun.inet6-address: 1 prefix", shown, StringComparison.Ordinal);

        Assert.All(
            new[] { "alice", "bob", "carol", "192.168", "10.9.8", "fd5e", "71c2", "/Users", "made-up", "Made Up", "intranet", "8388", "12345", "10443", "en7" },
            madeUp => Assert.DoesNotContain(madeUp, shown, StringComparison.Ordinal));
    }

    // An administrator is shown the engine's own detail, as before. A user name, a key, and a password are shown
    // to an administrator no more than to anyone.
    [Fact]
    public void An_administrator_is_shown_the_engines_own_detail_and_still_no_user_name_and_no_key()
    {
        var shown = EverythingShown(EngineFullOfDetail(), withEngineDetail: true);

        Assert.Contains("rules[0]: InUser,2 users,slow; rules[1]: SrcIPCIDR,192.168.7.23/32,slow; rules[2]: ProcessPath,/Users/carol/Applications/Made Up.app/Contents/MacOS/made-up,slow", shown, StringComparison.Ordinal);
        Assert.Contains("rules[5]: AND,user names not shown,slow, disabled", shown, StringComparison.Ordinal);
        Assert.Contains("rules[6]: SubRules,user names not shown,games", shown, StringComparison.Ordinal);
        Assert.Contains("allow-lan: true, bind-address: 192.168.7.1, lan-allowed-ips: 192.168.7.0/24, 10.9.8.0/24, lan-disallowed-ips: 192.168.7.99/32", shown, StringComparison.Ordinal);
        Assert.Contains("authentication: 2 users, skip-auth-prefixes: 192.168.7.0/24", shown, StringComparison.Ordinal);
        Assert.Contains("tun.inet6-address: fd5e:71c2:9a40::7/126", shown, StringComparison.Ordinal);
        Assert.Contains("ss-config: set, vmess-config: set, tuic-server.enable: true", shown, StringComparison.Ordinal);

        Assert.All(
            new[] { "alice", "bob", "made-up-ss-password", "made-up-tuic-password", "made-up-vmess-id", "made-up-tuic-token", "server.crt", "server.key", "8388", "12345", "10443" },
            madeUp => Assert.DoesNotContain(madeUp, shown, StringComparison.Ordinal));
    }

    // Whatever writes the engine's words without saying for whom, writes the plain telling.
    [Fact]
    public void The_engines_words_written_without_saying_for_whom_are_the_plain_telling()
    {
        var says = RuleSays("SrcIPCIDR", "192.168.7.23/32", "Exit");

        Assert.Equal("rules[0]: SrcIPCIDR,Exit", says.ToString());
        Assert.Equal("rules[0]: SrcIPCIDR,Exit", $"{says}");

        // A record prints what it holds. Printed, an outcome of the audit shows the plain telling and no other.
        var printed = string.Join('\n', LeakRules.Audit(EngineFullOfDetail(), MachineIpv6.NoGlobalAddress).Outcomes.Select(outcome => outcome.ToString()));
        Assert.Contains("rules[1]: SrcIPCIDR,slow", printed, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168", printed, StringComparison.Ordinal);
    }
}
