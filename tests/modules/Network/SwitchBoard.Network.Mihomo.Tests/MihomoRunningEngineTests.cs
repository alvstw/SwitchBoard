using System.Buffers;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Mihomo.Payloads;
using static SwitchBoard.Network.Mihomo.Tests.EngineAnswers;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// The engine as the leak audit reads it: the four calls it is read by, and the translation of what they answer.
/// The answers are written from mihomo's source at v1.19.31, in <see cref="EngineAnswers"/>.
/// </summary>
public sealed class MihomoRunningEngineTests
{
    private const LeakNotToldReason NotAnswered = LeakNotToldReason.NotAnswered;
    private const LeakNotToldReason NotUnderstood = LeakNotToldReason.NotUnderstood;

    private static readonly VersionPayload Verified = new() { Version = "v1.19.31" };

    /// <summary>The reading the translator makes of four answers, each as the bytes the controller would send.</summary>
    private static RunningEngine Read(JsonElement? settings = null, JsonElement? rules = null, JsonElement? proxies = null, VersionPayload? version = null)
    {
        static ReadOnlySequence<byte> Sent(JsonElement? changed, string ordinary) => new(Encoding.UTF8.GetBytes(changed?.GetRawText() ?? ordinary));

        var read = MihomoTranslator.ToRunningEngine(version ?? Verified, Sent(settings, Configs), Sent(rules, Rules), Sent(proxies, Proxies));
        return read.IsSuccess ? read.Value : throw new Xunit.Sdk.XunitException($"The answers were not read: {read.Error.Message}");
    }

    /// <summary>The engine's words as an administrator is shown them, and, where that differs, as an observer is.</summary>
    private static EngineWords Words(string inDetail, string? plainly = null) => EngineWords.Of(inDetail, plainly ?? inDetail);

    private static RunningEngine WithSettings(Action<JsonObject> change, VersionPayload? version = null) => Read(Changed(Configs, change), version: version);

    private static IReadOnlyList<RunningRule> RulesOf(RunningEngine engine) => engine.Rules.TryGet(out var rules) ? rules : throw new Xunit.Sdk.XunitException($"The rules were not told: {engine.Rules.EngineSays.InDetail}");

    private static RunningProxies ProxiesOf(RunningEngine engine) => engine.Proxies.TryGet(out var proxies) ? proxies : throw new Xunit.Sdk.XunitException($"The proxies were not told: {engine.Proxies.EngineSays.InDetail}");

    private static ProxyName Name(string value) => ProxyName.Create(value).Value;

    private static (bool Told, T? Value, LeakNotToldReason? Why, string Says) Seen<T>(Told<T> told) =>
        (told.IsTold, told.TryGet(out var value) ? value : default, told.Why, told.EngineSays.InDetail);

    /// <summary>A controller that answers each path with its own canned answer, and records what it was asked.</summary>
    private static StubHandler Controller(Func<string, (HttpStatusCode Status, string Body)>? answer = null) => new(request =>
    {
        var path = request.RequestUri!.AbsolutePath;
        var (status, body) = answer?.Invoke(path) ?? Ordinary(path);
        return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    });

    private static (HttpStatusCode Status, string Body) Ordinary(string path) => path switch
    {
        "/version" => (HttpStatusCode.OK, EngineAnswers.Version),
        "/configs" => (HttpStatusCode.OK, Configs),
        "/rules" => (HttpStatusCode.OK, Rules),
        "/proxies" => (HttpStatusCode.OK, Proxies),
        _ => (HttpStatusCode.NotFound, """{"message":"Resource not found"}"""),
    };

    // ---- the calls -------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: the leak audit reads, and nothing else. Its calls are four GETs to fixed paths, with no
    // body and nothing of a caller's in them.
    [Fact]
    public async Task The_engine_is_read_by_four_gets_to_fixed_paths_and_by_nothing_else()
    {
        var controller = Controller();

        var read = await controller.CreateGateway().ReadRunningAsync(CancellationToken.None);

        Assert.True(read.IsSuccess);
        Assert.Equal(
            [
                (HttpMethod.Get, "http://127.0.0.1:9090/configs", null),
                (HttpMethod.Get, "http://127.0.0.1:9090/proxies", null),
                (HttpMethod.Get, "http://127.0.0.1:9090/rules", null),
                (HttpMethod.Get, "http://127.0.0.1:9090/version", null),
            ],
            controller.Requests.OrderBy(request => request.Target, StringComparer.Ordinal));
    }

    // SECURITY INVARIANT: the adapter is an allowlist of controller calls. A call that joins it is a security
    // decision, and it is seen here first. None of these switches a rule off, tests a whole group, or reloads.
    [Fact]
    public void The_calls_the_adapter_can_make_to_the_controller_are_the_ones_on_the_list()
    {
        var calls = typeof(MihomoApiClient)
            .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Select(method => method.Name)
            .Order(StringComparer.Ordinal);

        Assert.Equal(
            ["GetConfigAsync", "GetProxiesAsync", "GetVersionAsync", "ReadConfigAsync", "ReadProxiesAsync", "ReadRulesAsync", "SelectProxyAsync", "TestDelayAsync"],
            calls);
    }

    [Fact]
    public async Task What_the_engine_answers_is_read_into_an_engine_in_which_every_check_can_be_told()
    {
        var engine = (await Controller().CreateGateway().ReadRunningAsync(CancellationToken.None)).Value;

        var audit = LeakRules.Audit(engine, MachineIpv6.NoGlobalAddress);

        Assert.Equal("v1.19.31", audit.EngineVersion);
        Assert.Empty(audit.Findings);
        Assert.Equal([LeakCheck.Listeners, LeakCheck.Dns], audit.CannotBeTold.Select(notTold => notTold.Check));
        Assert.Equal(LeakRules.Checks.Count - 2, audit.InOrder.Count());
    }

    // SECURITY INVARIANT: an engine that does not answer one of the four reads is unavailable. The audit is not
    // made from the rest, and the controller's own error text is not passed on.
    [Theory]
    [InlineData("/version", HttpStatusCode.InternalServerError)]
    [InlineData("/configs", HttpStatusCode.Unauthorized)]
    [InlineData("/rules", HttpStatusCode.NotFound)]
    [InlineData("/rules", HttpStatusCode.InternalServerError)]
    [InlineData("/proxies", HttpStatusCode.Forbidden)]
    public async Task An_engine_that_does_not_answer_one_of_the_reads_is_unavailable_without_its_own_error_text(string unanswered, HttpStatusCode status)
    {
        var controller = Controller(path => path == unanswered
            ? (status, """{"message":"open /var/root/.config/mihomo/config.yaml: permission denied"}""")
            : Ordinary(path));

        var read = await controller.CreateGateway().ReadRunningAsync(CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(read.Error);
        Assert.DoesNotContain("/var/root", read.Error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/version")]
    [InlineData("/configs")]
    [InlineData("/rules")]
    [InlineData("/proxies")]
    public async Task An_answer_that_is_not_json_is_an_engine_that_is_unavailable(string garbled)
    {
        var controller = Controller(path => path == garbled ? (HttpStatusCode.OK, "<html>not the controller</html>") : Ordinary(path));

        var read = await controller.CreateGateway().ReadRunningAsync(CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(read.Error);
    }

    [Fact]
    public async Task An_engine_that_cannot_be_reached_or_does_not_answer_in_time_is_unavailable_and_a_caller_that_gave_up_is_cancelled()
    {
        var unreachable = StubHandler.Throws(new HttpRequestException("Connection refused")).CreateGateway();
        var timedOut = StubHandler.Throws(new TaskCanceledException("timeout")).CreateGateway();

        Assert.IsType<EngineUnavailableError>((await unreachable.ReadRunningAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await timedOut.ReadRunningAsync(CancellationToken.None)).Error);

        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StubHandler.Throws(new TaskCanceledException("cancelled")).CreateGateway().ReadRunningAsync(cancellation.Token));
    }

    // An answer that came, and is JSON of another shape, is not an engine that is away. It is a reading in which
    // that part is not told, so that the audit can say what it could not look at.
    [Theory]
    [InlineData("/configs", "[]")]
    [InlineData("/configs", "null")]
    [InlineData("/configs", "\"rule\"")]
    [InlineData("/rules", """{"rules":"all of them"}""")]
    [InlineData("/rules", "{}")]
    [InlineData("/rules", "7")]
    [InlineData("/proxies", """{"proxies":[1,2,3]}""")]
    [InlineData("/proxies", "true")]
    public async Task An_answer_of_another_shape_is_a_reading_in_which_that_part_is_not_told(string path, string body)
    {
        var controller = Controller(asked => asked == path ? (HttpStatusCode.OK, body) : Ordinary(asked));

        var read = await controller.CreateGateway().ReadRunningAsync(CancellationToken.None);

        Assert.True(read.IsSuccess);
        var audit = LeakRules.Audit(read.Value, MachineIpv6.NoGlobalAddress);
        Assert.Empty(audit.Findings);
        Assert.True(audit.CannotBeTold.Count() > 2, "Nothing more was said to be untold than what never can be told.");
        var untold = path switch
        {
            "/configs" => new[] { LeakCheck.RoutingMode, LeakCheck.Tunnel, LeakCheck.InboundPorts, LeakCheck.InboundServers, LeakCheck.Ipv6, LeakCheck.Udp, LeakCheck.IcmpEcho, LeakCheck.FinalMatch, LeakCheck.RulesInForce, LeakCheck.LogLevel },
            "/rules" => [LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce],
            _ => [LeakCheck.Udp, LeakCheck.EmptyProxyGroups],
        };
        Assert.All(untold, check => Assert.Contains(audit.CannotBeTold, notTold => notTold.Check == check));
    }

    // ---- the version, and what a setting that is left out means --------------------------------------------

    [Theory]
    [InlineData("v1.19.31", "v1.19.31")]
    [InlineData("1.19.31", "1.19.31")]
    [InlineData(" v1.19.31\n", "v1.19.31")]
    public void On_a_version_whose_source_was_read_a_setting_that_is_left_out_is_off(string version, string shown)
    {
        var engine = WithSettings(
            settings =>
            {
                settings.Tun().Remove("disable-icmp-forwarding");
                settings.Tun().Remove("inet6-address");
            },
            new VersionPayload { Version = version });

        Assert.Equal(shown, engine.Version);
        Assert.Equal((true, true, null, "tun.disable-icmp-forwarding: absent"), Seen(engine.Tunnel.ForwardsIcmpEcho));
        Assert.Equal((true, false, null, "tun.inet6-address: absent"), Seen(engine.Tunnel.HasIpv6Address));
    }

    // SECURITY INVARIANT: what a field's absence means is known for the versions that were read, and for no
    // other. On any other engine it is not told, and never taken for "off" or for "on".
    [Theory]
    [InlineData("v1.19.32")]
    [InlineData("v1.19.3")]
    [InlineData("alpha-0f3a9c1")]
    [InlineData("vv1.19.31")]
    [InlineData("v1.19.31-smart")]
    [InlineData("")]
    [InlineData(null)]
    public void On_any_other_version_a_setting_that_is_left_out_is_not_told(string? version)
    {
        var engine = WithSettings(
            settings =>
            {
                settings.Tun().Remove("disable-icmp-forwarding");
                settings.Tun().Remove("inet6-address");
            },
            new VersionPayload { Version = version });

        Assert.Equal((false, false, LeakNotToldReason.EngineNotVerified, "tun.disable-icmp-forwarding: absent"), Seen(engine.Tunnel.ForwardsIcmpEcho));
        Assert.Equal((false, false, LeakNotToldReason.EngineNotVerified, "tun.inet6-address: absent"), Seen(engine.Tunnel.HasIpv6Address));
        Assert.Equal(string.IsNullOrEmpty(version) ? "unknown" : version, engine.Version);

        // A setting that is there says what it says, on any version.
        var present = Read(version: new VersionPayload { Version = version });
        Assert.Equal((true, false, null, "tun.disable-icmp-forwarding: true"), Seen(present.Tunnel.ForwardsIcmpEcho));
        Assert.Equal((true, true, null, "tun.inet6-address: fdfe:dcba:9876::1/126"), Seen(present.Tunnel.HasIpv6Address));
    }

    // ---- GET /configs ----------------------------------------------------------------------------------------

    [Theory]
    [InlineData("rule", RoutingMode.Rule)]
    [InlineData("global", RoutingMode.Global)]
    [InlineData("direct", RoutingMode.Direct)]
    public void The_routing_mode_is_read_with_the_engines_own_word_beside_it(string written, RoutingMode expected)
    {
        var engine = WithSettings(settings => settings["mode"] = written);

        Assert.Equal((true, expected, null, $"mode: {written}"), Seen(engine.Mode));
    }

    [Fact]
    public void A_mode_that_is_not_known_missing_or_of_another_kind_is_not_told()
    {
        Assert.Equal((false, default(RoutingMode), NotUnderstood, "mode: script"), Seen(WithSettings(settings => settings["mode"] = "script").Mode));
        Assert.Equal((false, default(RoutingMode), NotUnderstood, "mode: not text"), Seen(WithSettings(settings => settings["mode"] = 1).Mode));
        Assert.Equal((false, default(RoutingMode), NotAnswered, "mode: absent"), Seen(WithSettings(settings => settings.Remove("mode")).Mode));
    }

    [Fact]
    public void The_tunnel_is_read_field_by_field()
    {
        var tunnel = Read().Tunnel;

        Assert.Equal((true, true, null, "tun.enable: true"), Seen(tunnel.Enabled));
        Assert.Equal((true, true, null, "tun.auto-route: true"), Seen(tunnel.SetsRoutes));
        Assert.Equal((true, true, null, "tun.inet6-address: fdfe:dcba:9876::1/126"), Seen(tunnel.HasIpv6Address));
        Assert.Equal((true, false, null, "tun.disable-icmp-forwarding: true"), Seen(tunnel.ForwardsIcmpEcho));

        var off = WithSettings(settings =>
        {
            settings.Tun()["enable"] = false;
            settings.Tun()["auto-route"] = false;
            settings.Tun()["inet6-address"] = new JsonArray();
            settings.Tun()["disable-icmp-forwarding"] = false;
        }).Tunnel;
        Assert.Equal((true, false, null, "tun.enable: false"), Seen(off.Enabled));
        Assert.Equal((true, false, null, "tun.auto-route: false"), Seen(off.SetsRoutes));
        Assert.Equal((true, false, null, "tun.inet6-address: none"), Seen(off.HasIpv6Address));
        Assert.Equal((true, true, null, "tun.disable-icmp-forwarding: false"), Seen(off.ForwardsIcmpEcho));
    }

    [Fact]
    public void A_tunnel_that_is_missing_or_of_another_kind_leaves_all_of_it_not_told()
    {
        var missing = WithSettings(settings => settings.Remove("tun")).Tunnel;
        var wrong = WithSettings(settings => settings["tun"] = "utun8").Tunnel;
        var fieldWrong = WithSettings(settings =>
        {
            settings.Tun()["enable"] = "yes";
            settings.Tun()["inet6-address"] = "fdfe:dcba:9876::1/126";
            settings.Tun()["disable-icmp-forwarding"] = 1;
            settings.Tun().Remove("auto-route");
        }).Tunnel;

        Assert.All(new[] { missing.Enabled, missing.SetsRoutes, missing.HasIpv6Address, missing.ForwardsIcmpEcho }, told => Assert.Equal((false, false, NotAnswered, "tun: absent"), Seen(told)));
        Assert.All(new[] { wrong.Enabled, wrong.SetsRoutes, wrong.HasIpv6Address, wrong.ForwardsIcmpEcho }, told => Assert.Equal((false, false, NotUnderstood, "tun: not an object"), Seen(told)));
        Assert.Equal((false, false, NotUnderstood, "tun.enable: not true or false"), Seen(fieldWrong.Enabled));
        Assert.Equal((false, false, NotAnswered, "tun.auto-route: absent"), Seen(fieldWrong.SetsRoutes));
        Assert.Equal((false, false, NotUnderstood, "tun.inet6-address: not a list"), Seen(fieldWrong.HasIpv6Address));
        Assert.Equal((false, false, NotUnderstood, "tun.disable-icmp-forwarding: not true or false"), Seen(fieldWrong.ForwardsIcmpEcho));
    }

    [Fact]
    public void The_inbound_ports_that_are_open_are_the_ones_that_are_not_zero()
    {
        var one = Read().Inbound.OpenPorts;
        var several = WithSettings(settings =>
        {
            settings["port"] = 7892;
            settings["socks-port"] = 7891;
            settings["redir-port"] = 7893;
        }).Inbound.OpenPorts;
        var none = WithSettings(settings => settings["mixed-port"] = 0).Inbound.OpenPorts;

        Assert.Equal([7890], one.TryGet(out var open) ? open : null);
        Assert.Equal("mixed-port: 7890, port: 0, socks-port: 0, redir-port: 0, tproxy-port: 0", one.EngineSays.InDetail);
        Assert.Equal([7890, 7892, 7891, 7893], several.TryGet(out open) ? open : null);
        Assert.Empty(none.TryGet(out open) ? open : [0]);
    }

    [Theory]
    [InlineData("mixed-port", null, NotAnswered, "mixed-port: absent")]
    [InlineData("socks-port", "\"7891\"", NotUnderstood, "socks-port: not a port")]
    [InlineData("port", "-1", NotUnderstood, "port: not a port")]
    [InlineData("redir-port", "65536", NotUnderstood, "redir-port: not a port")]
    [InlineData("tproxy-port", "7.5", NotUnderstood, "tproxy-port: not a port")]
    public void A_port_that_is_missing_or_is_no_port_leaves_the_open_ports_not_told(string name, string? written, LeakNotToldReason why, string says)
    {
        var ports = WithSettings(settings =>
        {
            settings.Remove(name);
            if (written is not null)
            {
                settings[name] = JsonNode.Parse(written);
            }
        }).Inbound.OpenPorts;

        Assert.Equal((false, why, says), (ports.IsTold, ports.Why, ports.EngineSays.InDetail));
    }

    // listener/listener.go, genAddr(): without allow-lan, 127.0.0.1 whatever the bind address says.
    [Theory]
    [InlineData(false, "*", false, "allow-lan: false")]
    [InlineData(false, "192.168.20.37", false, "allow-lan: false")]
    [InlineData(true, "*", true, "allow-lan: true, bind-address: *")]
    [InlineData(true, "", true, "allow-lan: true, bind-address: ")]
    [InlineData(true, "192.168.20.37", true, "allow-lan: true, bind-address: 192.168.20.37")]
    [InlineData(true, "0.0.0.0", true, "allow-lan: true, bind-address: 0.0.0.0")]
    [InlineData(true, "my-mac.example", true, "allow-lan: true, bind-address: my-mac.example")]
    [InlineData(true, "127.0.0.1", false, "allow-lan: true, bind-address: 127.0.0.1")]
    [InlineData(true, "127.0.0.2", false, "allow-lan: true, bind-address: 127.0.0.2")]
    [InlineData(true, "localhost", false, "allow-lan: true, bind-address: localhost")]
    [InlineData(true, "::1", false, "allow-lan: true, bind-address: ::1")]
    [InlineData(true, "[::1]", false, "allow-lan: true, bind-address: [::1]")]
    public void Other_machines_may_connect_when_lan_is_allowed_and_the_bind_address_is_not_this_macs_own(bool allowLan, string bindAddress, bool expected, string says)
    {
        var reach = WithSettings(settings =>
        {
            settings["allow-lan"] = allowLan;
            settings["bind-address"] = bindAddress;
        }).Inbound.OtherMachinesMayConnect;

        Assert.Equal((true, expected, null, says), Seen(reach));
    }

    [Fact]
    public void Who_may_connect_is_not_told_when_either_setting_cannot_be_read_and_the_filter_of_sources_is_shown_beside_it()
    {
        Assert.Equal((false, false, NotAnswered, "allow-lan: absent"), Seen(WithSettings(settings => settings.Remove("allow-lan")).Inbound.OtherMachinesMayConnect));
        Assert.Equal((false, false, NotUnderstood, "allow-lan: not true or false"), Seen(WithSettings(settings => settings["allow-lan"] = "true").Inbound.OtherMachinesMayConnect));

        var noBind = WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings.Remove("bind-address");
        });
        Assert.Equal((false, false, NotAnswered, "allow-lan: true, bind-address: absent"), Seen(noBind.Inbound.OtherMachinesMayConnect));

        var filtered = WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["lan-allowed-ips"] = new JsonArray("192.168.20.0/24");
            settings["lan-disallowed-ips"] = new JsonArray("192.168.20.99/32");
        });
        Assert.Equal(
            (true, true, null, "allow-lan: true, bind-address: *, lan-allowed-ips: 192.168.20.0/24, lan-disallowed-ips: 192.168.20.99/32"),
            Seen(filtered.Inbound.OtherMachinesMayConnect));
    }

    // adapter/inbound/auth.go: a source in skip-auth-prefixes is let in without a user name and password.
    [Theory]
    [InlineData("null", "null", false, "authentication: none")]
    [InlineData("[]", "null", false, "authentication: none")]
    [InlineData("""["alice"]""", "null", true, "authentication: 1 user")]
    [InlineData("""["alice","bob"]""", "[]", true, "authentication: 2 users")]
    [InlineData("""["alice"]""", """["127.0.0.1/32","::1/128"]""", true, "authentication: 1 user, skip-auth-prefixes: 127.0.0.1/32, ::1/128")]
    [InlineData("""["alice"]""", """["127.0.0.1/8"]""", true, "authentication: 1 user, skip-auth-prefixes: 127.0.0.1/8")]
    [InlineData("""["alice"]""", """["192.168.0.0/16"]""", false, "authentication: 1 user, skip-auth-prefixes: 192.168.0.0/16")]
    [InlineData("""["alice"]""", """["127.0.0.1/32","0.0.0.0/0"]""", false, "authentication: 1 user, skip-auth-prefixes: 127.0.0.1/32, 0.0.0.0/0")]
    [InlineData("""["alice"]""", """["127.0.0.0/7"]""", false, "authentication: 1 user, skip-auth-prefixes: 127.0.0.0/7")]
    [InlineData("""["alice"]""", """["::1/64"]""", false, "authentication: 1 user, skip-auth-prefixes: ::1/64")]
    [InlineData("""["alice"]""", """["not a range"]""", false, "authentication: 1 user, skip-auth-prefixes: not a range")]
    [InlineData("""["alice"]""", """[7]""", false, "authentication: 1 user, skip-auth-prefixes: ?")]
    public void Every_other_machine_authenticates_only_when_there_are_users_and_no_other_source_is_let_in_without(string users, string skipped, bool expected, string says)
    {
        var authenticates = WithSettings(settings =>
        {
            settings["authentication"] = JsonNode.Parse(users);
            settings["skip-auth-prefixes"] = JsonNode.Parse(skipped);
        }).Inbound.EveryOtherMachineAuthenticates;

        Assert.Equal((true, expected, null, says), Seen(authenticates));
    }

    [Fact]
    public void Authentication_that_cannot_be_read_is_not_told_and_a_user_name_is_never_shown()
    {
        Assert.Equal((false, false, NotAnswered, "authentication: absent"), Seen(WithSettings(settings => settings.Remove("authentication")).Inbound.EveryOtherMachineAuthenticates));
        Assert.Equal((false, false, NotUnderstood, "authentication: not a list"), Seen(WithSettings(settings => settings["authentication"] = "alice:made-up").Inbound.EveryOtherMachineAuthenticates));

        var skippedWrong = WithSettings(settings =>
        {
            settings["authentication"] = new JsonArray("alice");
            settings["skip-auth-prefixes"] = "127.0.0.1/32";
        });
        Assert.Equal((false, false, NotUnderstood, "authentication: 1 user, skip-auth-prefixes: not a list"), Seen(skippedWrong.Inbound.EveryOtherMachineAuthenticates));
        Assert.DoesNotContain("alice", Everything(skippedWrong), StringComparison.Ordinal);
    }

    [Fact]
    public void A_server_of_another_protocol_is_seen_by_its_setting_being_set()
    {
        var none = Read().Inbound.OtherServers;
        var all = WithSettings(settings =>
        {
            settings["ss-config"] = "ss://Y2hhY2hhMjA6bWFkZS11cC1wYXNzd29yZA@:8388";
            settings["vmess-config"] = "vmess://1:0b0d1f6e-0001-4000-8000-0000000000aa@:12345";
            settings["tuic-server"]!["enable"] = true;
        }).Inbound.OtherServers;

        Assert.Empty(none.TryGet(out var running) ? running : ["not told"]);
        Assert.Equal("ss-config: empty, vmess-config: empty, tuic-server.enable: false", none.EngineSays.InDetail);
        Assert.Equal(["Shadowsocks", "VMess", "TUIC"], all.TryGet(out running) ? running : null);
        Assert.Equal("ss-config: set, vmess-config: set, tuic-server.enable: true", all.EngineSays.InDetail);
    }

    // A server that is seen to run is said, whatever else could not be read. That none runs is said only when
    // all three settings were read.
    [Fact]
    public void That_no_server_runs_is_said_only_when_every_setting_for_one_was_read()
    {
        var oneSeen = WithSettings(settings =>
        {
            settings["ss-config"] = "ss://made-up@:8388";
            settings.Remove("tuic-server");
            settings["vmess-config"] = 5;
        }).Inbound.OtherServers;
        var noneSeen = WithSettings(settings => settings.Remove("tuic-server")).Inbound.OtherServers;
        var wrongKind = WithSettings(settings => settings["vmess-config"] = false).Inbound.OtherServers;
        var tuicWrong = WithSettings(settings => settings["tuic-server"] = "on").Inbound.OtherServers;

        Assert.Equal(["Shadowsocks"], oneSeen.TryGet(out var running) ? running : null);
        Assert.Equal((false, NotAnswered, "tuic-server: absent"), (noneSeen.IsTold, noneSeen.Why, noneSeen.EngineSays.InDetail));
        Assert.Equal((false, NotUnderstood, "vmess-config: not text"), (wrongKind.IsTold, wrongKind.Why, wrongKind.EngineSays.InDetail));
        Assert.Equal((false, NotUnderstood, "tuic-server: not an object"), (tuicWrong.IsTold, tuicWrong.Why, tuicWrong.EngineSays.InDetail));
    }

    // SECURITY INVARIANT: the engine's settings in force hold the keys of the servers it runs. None of them
    // reaches the model, an audit, or anything shown.
    [Fact]
    public void A_key_in_the_engines_answer_never_reaches_the_reading_or_the_audit()
    {
        var engine = WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["authentication"] = new JsonArray("made-up-user");
            settings["ss-config"] = "ss://chacha20-ietf-poly1305:made-up-ss-password@:8388";
            settings["vmess-config"] = "vmess://1:made-up-vmess-id@:12345";
            settings["tuic-server"] = new JsonObject
            {
                ["enable"] = true,
                ["listen"] = ":10443",
                ["token"] = new JsonArray("made-up-tuic-token"),
                ["users"] = new JsonObject { ["made-up-tuic-user"] = "made-up-tuic-password" },
                ["certificate"] = "/made/up/server.crt",
                ["private-key"] = "-----BEGIN PRIVATE KEY-----made-up-private-key-----END PRIVATE KEY-----",
                ["ech-key"] = "made-up-ech-key",
            };
        });

        var shown = Everything(engine);

        Assert.Contains("ss-config: set", shown, StringComparison.Ordinal);
        Assert.Contains("authentication: 1 user", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("made-up", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("made/up", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("10443", shown, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("debug", true)]
    [InlineData("info", false)]
    [InlineData("warning", false)]
    [InlineData("error", false)]
    [InlineData("silent", false)]
    public void The_log_level_is_debug_or_it_is_not(string level, bool debug)
    {
        Assert.Equal((true, debug, null, $"log-level: {level}"), Seen(WithSettings(settings => settings["log-level"] = level).DebugLogLevel));
    }

    [Fact]
    public void A_log_level_that_is_not_known_and_an_ipv6_setting_that_is_no_switch_are_not_told()
    {
        Assert.Equal((false, false, NotUnderstood, "log-level: verbose"), Seen(WithSettings(settings => settings["log-level"] = "verbose").DebugLogLevel));
        Assert.Equal((false, false, NotAnswered, "log-level: absent"), Seen(WithSettings(settings => settings.Remove("log-level")).DebugLogLevel));
        Assert.Equal((true, true, null, "ipv6: true"), Seen(Read().Ipv6));
        Assert.Equal((true, false, null, "ipv6: false"), Seen(WithSettings(settings => settings["ipv6"] = false).Ipv6));
        Assert.Equal((false, false, NotUnderstood, "ipv6: not true or false"), Seen(WithSettings(settings => settings["ipv6"] = "false").Ipv6));
        Assert.Equal((false, false, NotAnswered, "ipv6: absent"), Seen(WithSettings(settings => settings.Remove("ipv6")).Ipv6));
    }

    // ---- an answer that came in parts ------------------------------------------------------------------------

    private sealed class Part : ReadOnlySequenceSegment<byte>
    {
        public Part(ReadOnlyMemory<byte> bytes, Part? after)
        {
            Memory = bytes;
            if (after is not null)
            {
                RunningIndex = after.RunningIndex + after.Memory.Length;
                after.Next = this;
            }
        }
    }

    /// <summary>An answer as it is read off a connection: in parts of a size, wherever in a value a part ends.</summary>
    private static ReadOnlySequence<byte> InParts(string answer, int size)
    {
        var bytes = Encoding.UTF8.GetBytes(answer);
        Part? first = null;
        Part? last = null;
        for (var from = 0; from < bytes.Length; from += size)
        {
            last = new Part(bytes.AsMemory(from, Math.Min(size, bytes.Length - from)), last);
            first ??= last;
        }

        return new ReadOnlySequence<byte>(first!, 0, last!, last!.Memory.Length);
    }

    // An answer is read off the connection in parts, and a name, a text, or an escape may lie across two of
    // them. What is read is the same wherever the parts end: at every byte, and at sizes that fall anywhere.
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(13)]
    [InlineData(64)]
    [InlineData(1021)]
    public void What_is_read_of_an_answer_does_not_depend_on_where_its_parts_end(int size)
    {
        // Names and texts with an escape in them, and characters of more than one byte, so that both can be cut.
        var rules = Changed(Rules, answer =>
        {
            answer.RuleList().Insert(0, Rule("DomainSuffix", "\u6771\u4EAC.made-up.example", "\U0001F1EF\U0001F1F5 Tokyo <01>"));
            answer.RuleList().Insert(1, Rule("ProcessPath", "/Users/carol/Made \"Up\"/app", "Exit", disabled: true));
        }).GetRawText();
        var proxies = Changed(Proxies, answer =>
        {
            answer.ProxyMap()["\U0001F1EF\U0001F1F5 Tokyo <01>"] = Proxy("\U0001F1EF\U0001F1F5 Tokyo <01>", "Trojan", udp: false);
            answer.ProxyMap()["Sp\u00E9cial & \"quoted\""] = Group("Sp\u00E9cial", "LoadBalance", string.Empty, udp: true, "\U0001F1EF\U0001F1F5 Tokyo <01>", "tokyo");
        }).GetRawText();
        var whole = MihomoTranslator.ToRunningEngine(Verified, InParts(Configs, int.MaxValue), InParts(rules, int.MaxValue), InParts(proxies, int.MaxValue)).Value;

        var inParts = MihomoTranslator.ToRunningEngine(Verified, InParts(Configs, size), InParts(rules, size), InParts(proxies, size)).Value;

        Assert.Equal(7, RulesOf(whole).Count);
        Assert.Equal(14, ProxiesOf(whole).ByName.Count);
        Assert.Equal(RulesOf(whole), RulesOf(inParts));
        Assert.Equal(ProxiesOf(whole).ByName.Values.OrderBy(proxy => proxy.Name), ProxiesOf(inParts).ByName.Values.OrderBy(proxy => proxy.Name), Same);
        Assert.Equal(Everything(whole), Everything(inParts));
        Assert.Equal((whole.Rules.EngineSays, whole.Proxies.EngineSays), (inParts.Rules.EngineSays, inParts.Proxies.EngineSays));
    }

    // Text that cannot be read is found out as that when it lies across two parts as well.
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(9)]
    public void Text_that_cannot_be_read_is_not_understood_wherever_the_parts_of_an_answer_end(int size)
    {
        var rules = Rules.Replace("\"type\": \"GeoIP\"", "\"type\": \"Geo\\ud800IP\"", StringComparison.Ordinal);
        var proxies = Proxies.Replace("\"office\": {", "\"off\\udc00ice\": {", StringComparison.Ordinal);

        var read = MihomoTranslator.ToRunningEngine(Verified, InParts(Configs, size), InParts(rules, size), InParts(proxies, size)).Value;

        Assert.Equal((NotUnderstood, "rules[1]: not a rule SwitchBoard can read"), (read.Rules.Why, read.Rules.EngineSays.InDetail));
        Assert.Equal(NotUnderstood, read.Proxies.Why);
        Assert.Equal((true, RoutingMode.Rule, null, "mode: rule"), Seen(read.Mode));
    }

    // An answer that is not JSON is an engine that is unavailable, wherever its parts end and wherever it stops being JSON.
    [Theory]
    [InlineData("")]
    [InlineData("<html>not the controller</html>")]
    [InlineData("""{"rules":[{"type":"Match","payload":"","proxy":"Exit"}""")]
    [InlineData("""{"rules":[]} trailing""")]
    [InlineData("""{"rules":[],}""")]
    [InlineData("""{"rules":[{"type":"Match",,}]}""")]
    public void An_answer_that_is_not_json_anywhere_is_an_engine_that_is_unavailable(string answer)
    {
        static ReadOnlySequence<byte> Sent(string text, int size) => text.Length == 0 ? ReadOnlySequence<byte>.Empty : InParts(text, size);

        foreach (var size in new[] { 1, 3, int.MaxValue })
        {
            Assert.IsType<EngineUnavailableError>(MihomoTranslator.ToRunningEngine(Verified, Sent(Configs, size), Sent(answer, size), Sent(Proxies, size)).Error);
            Assert.IsType<EngineUnavailableError>(MihomoTranslator.ToRunningEngine(Verified, Sent(Configs, size), Sent(Rules, size), Sent(answer.Replace("rules", "proxies", StringComparison.Ordinal), size)).Error);
            Assert.IsType<EngineUnavailableError>(MihomoTranslator.ToRunningEngine(Verified, Sent(answer, size), Sent(Rules, size), Sent(Proxies, size)).Error);
        }
    }

    // ---- a value of another kind than expected, and a field that is left out -------------------------------

    // listener/config/tun.go: "inet6-address" is a list of prefixes, each written as text. SECURITY INVARIANT: a
    // list that holds anything else is not understood. That it holds something is not that the tunnel has an
    // IPv6 address.
    [Theory]
    [InlineData("""[""]""")]
    [InlineData("""[null]""")]
    [InlineData("""[7]""")]
    [InlineData("""[{}]""")]
    [InlineData("""["198.18.0.1/30"]""")]
    [InlineData("""["invalid Prefix"]""")]
    [InlineData("""["fdfe:dcba:9876::1"]""")]
    [InlineData("""["fdfe:dcba:9876::1/129"]""")]
    [InlineData("""["fdfe:dcba:9876::1/-1"]""")]
    [InlineData("""["fdfe:dcba:9876::1/ 64"]""")]
    [InlineData("""["fdfe:dcba:9876::1/126/7"]""")]
    [InlineData("""["[fdfe:dcba:9876::1]/126"]""")]
    [InlineData("""["fe80::1%en0/64"]""")]
    [InlineData("""["::ffff:198.18.0.1/126"]""")]
    [InlineData("""["fdfe:dcba:9876::1/126", 7]""")]
    [InlineData("""["fdfe:dcba:9876::1/126", "198.18.0.1/30"]""")]
    public void A_tunnel_address_that_is_no_ipv6_prefix_is_not_understood_and_never_an_ipv6_address(string written)
    {
        var engine = WithSettings(settings => settings.Tun()["inet6-address"] = JsonNode.Parse(written));

        Assert.Equal((false, false, NotUnderstood, "tun.inet6-address: not a list of IPv6 prefixes"), Seen(engine.Tunnel.HasIpv6Address));
        Assert.Equal(LeakNotToldReason.NotUnderstood, Assert.IsType<LeakCheckNotTold>(LeakRules.Look(LeakCheck.Ipv6, engine, MachineIpv6.GlobalAddressOn("en0"))).Reason);
    }

    [Fact]
    public void A_tunnel_whose_addresses_are_each_an_ipv6_prefix_has_an_ipv6_address()
    {
        var engine = WithSettings(settings => settings.Tun()["inet6-address"] = new JsonArray("fdfe:dcba:9876::1/126", "2001:db8:99::1/64", "::/0"));

        Assert.Equal((true, true, null, "tun.inet6-address: fdfe:dcba:9876::1/126, 2001:db8:99::1/64, ::/0"), Seen(engine.Tunnel.HasIpv6Address));
    }

    // hub/executor/executor.go, GetGeneral(): "authentication" is the user names, each a text that is not empty.
    // SECURITY INVARIANT: a list that holds anything else is not understood, and is never counted as users:
    // counted, it would turn inbound ports open to other machines into ports that ask for a password.
    [Theory]
    [InlineData("[null]")]
    [InlineData("[7, {}]")]
    [InlineData("""[""]""")]
    [InlineData("""["alice", 7]""")]
    [InlineData("""["alice", ""]""")]
    [InlineData("""[["alice"]]""")]
    public void Users_that_are_not_names_are_not_understood_and_never_counted(string users)
    {
        var engine = WithSettings(settings =>
        {
            settings["allow-lan"] = true;
            settings["authentication"] = JsonNode.Parse(users);
        });

        Assert.Equal((false, false, NotUnderstood, "authentication: not a list of user names"), Seen(engine.Inbound.EveryOtherMachineAuthenticates));
        var finding = Assert.IsType<LeakFinding>(LeakRules.Look(LeakCheck.InboundPorts, engine, MachineIpv6.NoGlobalAddress));
        Assert.Equal((LeakFindingKind.InboundOpen, LeakSeverity.Now), (finding.Kind, finding.Severity));
        Assert.DoesNotContain("alice", Everything(engine), StringComparison.Ordinal);
    }

    // config/config.go: "skip-auth-prefixes" has no omitempty, so v1.19.31 writes null while it holds nothing.
    // SECURITY INVARIANT: that a field which is null or left out means "none" is known for the versions that
    // were read and for no other.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Sources_let_in_without_a_password_count_as_none_when_left_out_only_on_a_version_whose_source_was_read(bool leftOut)
    {
        void Change(JsonObject settings)
        {
            settings["allow-lan"] = true;
            settings["authentication"] = new JsonArray("alice");
            settings["skip-auth-prefixes"] = null;
            if (leftOut)
            {
                settings.Remove("skip-auth-prefixes");
            }
        }

        var verified = WithSettings(Change);
        var unverified = WithSettings(Change, new VersionPayload { Version = "v9.9.9" });

        Assert.Equal((true, true, null, "authentication: 1 user"), Seen(verified.Inbound.EveryOtherMachineAuthenticates));
        Assert.Equal(
            (false, false, LeakNotToldReason.EngineNotVerified, $"authentication: 1 user, skip-auth-prefixes: {(leftOut ? "absent" : "null")}"),
            Seen(unverified.Inbound.EveryOtherMachineAuthenticates));

        // What is known is still said: the ports are open to other machines. That a password is asked is not made up.
        var finding = Assert.IsType<LeakFinding>(LeakRules.Look(LeakCheck.InboundPorts, unverified, MachineIpv6.NoGlobalAddress));
        Assert.Equal(LeakFindingKind.InboundOpen, finding.Kind);
        Assert.EndsWith("Whether a user name and password are asked of them could not be told.", finding.Seen, StringComparison.Ordinal);

        // A list that is there says what it says on any version.
        var present = WithSettings(
            settings =>
            {
                Change(settings);
                settings["skip-auth-prefixes"] = new JsonArray();
            },
            new VersionPayload { Version = "v9.9.9" });
        Assert.Equal((true, true, null, "authentication: 1 user"), Seen(present.Inbound.EveryOtherMachineAuthenticates));
    }

    // hub/route/rules.go: "extra" is written with omitempty, for a rule the engine can switch off.
    // SECURITY INVARIANT: that a rule without it is in force is known for the versions that were read and for
    // no other. On any other the rules are not told, and nothing is said to be in force.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_rule_that_does_not_say_whether_it_is_switched_off_is_in_force_only_on_a_version_whose_source_was_read(bool leftOut)
    {
        var rules = Changed(Rules, answer =>
        {
            foreach (var rule in answer.RuleList())
            {
                rule!["extra"] = null;
                if (leftOut)
                {
                    rule.AsObject().Remove("extra");
                }
            }
        });
        var oneOfThem = Changed(Rules, answer => answer.RuleList()[2]!.AsObject().Remove("extra"));
        var elsewhere = new VersionPayload { Version = "v9.9.9" };

        Assert.All(RulesOf(Read(rules: rules)), rule => Assert.False(rule.SwitchedOff));
        Assert.Equal(
            (false, LeakNotToldReason.EngineNotVerified, $"rules[0].extra: {(leftOut ? "absent" : "null")}"),
            (Read(rules: rules, version: elsewhere).Rules.IsTold, Read(rules: rules, version: elsewhere).Rules.Why, Read(rules: rules, version: elsewhere).Rules.EngineSays.InDetail));
        Assert.Equal("rules[2].extra: absent", Read(rules: oneOfThem, version: elsewhere).Rules.EngineSays.InDetail);

        var audit = LeakRules.Audit(Read(rules: rules, version: elsewhere), MachineIpv6.NoGlobalAddress);
        Assert.All(new[] { LeakCheck.RulesInForce, LeakCheck.Udp, LeakCheck.FinalMatch }, check =>
            Assert.Contains(audit.CannotBeTold, notTold => notTold.Check == check && notTold.Reason == LeakNotToldReason.EngineNotVerified));

        // A rule that does say is read on any version.
        Assert.Equal(5, RulesOf(Read(version: elsewhere)).Count);
    }

    // constant/adapters.go and adapter/outboundgroup: every group writes "all", and lists what the engine puts
    // in a group that has no member when it has none. SECURITY INVARIANT: a proxy of a group's kind without
    // that list is not a proxy that is no group. It is not understood, and neither is the list of proxies.
    [Theory]
    [InlineData("Selector", false)]
    [InlineData("Fallback", false)]
    [InlineData("URLTest", true)]
    [InlineData("LoadBalance", false)]
    [InlineData("LoadBalance", true)]
    [InlineData("Relay", false)]
    public void A_proxy_of_a_groups_kind_without_its_members_leaves_the_proxies_not_understood(string type, bool membersAreNull)
    {
        var engine = Read(proxies: Changed(Proxies, answer =>
        {
            foreach (var (_, proxy) in answer.ProxyMap().Where(entry => entry.Value!["all"] is not null).ToList())
            {
                proxy!["type"] = type;
                proxy["all"] = null;
                if (!membersAreNull)
                {
                    proxy.AsObject().Remove("all");
                }
            }
        }));

        Assert.Equal((false, NotUnderstood), (engine.Proxies.IsTold, engine.Proxies.Why));
        Assert.EndsWith("read, and then one SwitchBoard cannot read", engine.Proxies.EngineSays.InDetail, StringComparison.Ordinal);
        Assert.IsType<LeakCheckNotTold>(LeakRules.Look(LeakCheck.EmptyProxyGroups, engine, MachineIpv6.NoGlobalAddress));
        Assert.IsType<LeakCheckNotTold>(LeakRules.Look(LeakCheck.Udp, engine, MachineIpv6.NoGlobalAddress));
    }

    // ---- GET /rules ------------------------------------------------------------------------------------------

    [Fact]
    public void The_rules_are_read_in_the_engines_order_with_what_each_matches_and_names()
    {
        var engine = Read();

        Assert.Equal("rules: 5", engine.Rules.EngineSays.InDetail);
        Assert.Equal(
            [
                new RunningRule(0, RuleReach.SomeConnections, Name("Work"), false, Words("rules[0]: DomainSuffix,corp.example,Work", "rules[0]: DomainSuffix,Work")),
                new RunningRule(1, RuleReach.SomeConnections, Name("DIRECT"), false, Words("rules[1]: GeoIP,LAN,DIRECT", "rules[1]: GeoIP,DIRECT")),

                // A rule that names UDP through AND is a rule that matches some connections: it is not every UDP.
                new RunningRule(2, RuleReach.SomeConnections, Name("REJECT"), false, Words("rules[2]: AND,((Network,udp) && (DstPort,443)),REJECT", "rules[2]: AND,REJECT")),
                new RunningRule(3, RuleReach.NoUdp, Name("Exit"), false, Words("rules[3]: Network,tcp,Exit")),
                new RunningRule(4, RuleReach.Everything, Name("Exit"), false, Words("rules[4]: Match,Exit")),
            ],
            RulesOf(engine));
    }

    [Fact]
    public void A_rule_for_every_udp_connection_sub_rules_a_kind_that_is_not_known_and_a_rule_that_is_switched_off_are_each_told_apart()
    {
        var rules = RulesOf(Read(rules: Changed(Rules, answer =>
        {
            var list = answer.RuleList();
            list.Clear();
            list.Add(Rule("Network", "udp", "REJECT"));
            list.Add(Rule("Network", "UDP", "REJECT-DROP", disabled: true));
            list.Add(Rule("SubRules", "(Network,udp)", "games"));
            list.Add(Rule("QuantumMatch", "anything", "Exit"));

            // An engine that cannot switch a rule off says nothing of it.
            list.Add(Rule("Match", string.Empty, "Exit", disabled: null));
        })));

        Assert.Equal(
            [
                new RunningRule(0, RuleReach.AllUdp, Name("REJECT"), false, Words("rules[0]: Network,udp,REJECT")),
                new RunningRule(1, RuleReach.AllUdp, Name("REJECT-DROP"), true, Words("rules[1]: Network,UDP,REJECT-DROP, disabled")),
                new RunningRule(2, RuleReach.ThroughSubRules, null, false, Words("rules[2]: SubRules,(Network,udp),games", "rules[2]: SubRules,games")),
                new RunningRule(3, RuleReach.SomeConnections, Name("Exit"), false, Words("rules[3]: QuantumMatch,anything,Exit", "rules[3]: QuantumMatch,Exit")),
                new RunningRule(4, RuleReach.Everything, Name("Exit"), false, Words("rules[4]: Match,Exit")),
            ],
            rules);
    }

    public static TheoryData<string, string> RulesThatCannotBeRead => new()
    {
        { "not an object", "\"Match,Exit\"" },
        { "no type", """{"payload":"","proxy":"Exit"}""" },
        { "a type of another kind", """{"type":7,"payload":"","proxy":"Exit"}""" },
        { "no proxy", """{"type":"Match","payload":""}""" },
        { "a proxy whose name the model cannot hold", """{"type":"Match","payload":"","proxy":"Ex\u0000it"}""" },
        { "a blank proxy", """{"type":"Match","payload":"","proxy":" "}""" },
        { "extra that says nothing of being switched off", """{"type":"Match","payload":"","proxy":"Exit","extra":{"hitCount":3}}""" },
        { "extra of another kind", """{"type":"Match","payload":"","proxy":"Exit","extra":true}""" },
        { "switched off said as text", """{"type":"Match","payload":"","proxy":"Exit","extra":{"disabled":"no"}}""" },
        { "a payload of another kind", """{"type":"Network","payload":7,"proxy":"Exit","extra":{"disabled":false}}""" },
        { "a proxy of another kind", """{"type":"Match","payload":"","proxy":["Exit"],"extra":{"disabled":false}}""" },
    };

    // One rule that cannot be read leaves the rules not told: it could be the rule everything turns on.
    [Theory]
    [MemberData(nameof(RulesThatCannotBeRead))]
    public void One_rule_that_cannot_be_read_leaves_the_rules_not_told(string what, string rule)
    {
        var engine = Read(rules: Changed(Rules, answer => answer.RuleList().Insert(2, JsonNode.Parse(rule))));

        Assert.True(!engine.Rules.IsTold, what);
        Assert.Equal((NotUnderstood, "rules[2]: not a rule SwitchBoard can read"), (engine.Rules.Why, engine.Rules.EngineSays.InDetail));
    }

    [Fact]
    public void Rules_that_are_missing_or_no_list_are_not_told_and_no_rules_at_all_are_told_as_none()
    {
        Assert.Equal((false, NotAnswered, "rules: absent"), (Read(rules: Parse("{}")).Rules.IsTold, Read(rules: Parse("{}")).Rules.Why, Read(rules: Parse("{}")).Rules.EngineSays.InDetail));
        Assert.Equal((NotUnderstood, "rules: not a list"), (Read(rules: Parse("""{"rules":{}}""")).Rules.Why, Read(rules: Parse("""{"rules":{}}""")).Rules.EngineSays.InDetail));
        Assert.Equal((NotAnswered, "rules: absent"), (Read(rules: Parse("[]")).Rules.Why, Read(rules: Parse("[]")).Rules.EngineSays.InDetail));
        Assert.Empty(RulesOf(Read(rules: Parse("""{"rules":[]}"""))));
    }

    // The cap is reached, and one beyond it is not read in part.
    [Fact]
    public void As_many_rules_as_the_cap_are_read_and_one_more_leaves_the_rules_not_told()
    {
        static JsonElement Listed(int count)
        {
            var json = new StringBuilder("""{"rules":[""");
            for (var index = 0; index < count; index++)
            {
                json.Append(index == 0 ? string.Empty : ",").Append("""{"type":"Domain","payload":"a.example","proxy":"Exit"}""");
            }

            return Parse(json.Append("]}").ToString());
        }

        var atTheCap = Read(rules: Listed(MihomoTranslator.MaxRules));
        var beyond = Read(rules: Listed(MihomoTranslator.MaxRules + 1));

        Assert.Equal(MihomoTranslator.MaxRules, RulesOf(atTheCap).Count);
        Assert.Equal((false, LeakNotToldReason.TooMuch, "rules: 100001"), (beyond.Rules.IsTold, beyond.Rules.Why, beyond.Rules.EngineSays.InDetail));
    }

    // ---- GET /proxies ----------------------------------------------------------------------------------------

    [Fact]
    public void The_proxies_are_read_with_what_each_is_and_the_engines_own_word_on_udp()
    {
        var engine = Read();
        var proxies = ProxiesOf(engine);

        Assert.Equal("proxies: 12", engine.Proxies.EngineSays.InDetail);
        Assert.Equal(new RunningProxy(Name("tokyo"), ProxyKind.Exit, true, [], null, Words("proxies.tokyo: Shadowsocks, udp: true")), proxies.Find(Name("tokyo")), Same);
        Assert.Equal(
            new RunningProxy(Name("Exit"), ProxyKind.Group, true, [Name("tokyo"), Name("seattle"), Name("DIRECT")], Name("tokyo"), Words("proxies.Exit: Selector, udp: true, all: tokyo, seattle, DIRECT, now: tokyo")),
            proxies.Find(Name("Exit")),
            Same);
        Assert.Equal(["Exit", "GLOBAL", "Work"], proxies.Groups.Select(group => group.Name.Value).Order(StringComparer.Ordinal));
        Assert.Equal("proxies.GLOBAL: Selector, udp: true, all: DIRECT, REJECT, tokyo, seattle, and 3 more, now: DIRECT", proxies.Find(Name("GLOBAL"))!.EngineSays.InDetail);
        Assert.Equal(ProxyEnds.Carried, proxies.Ends().Of(Name("Work")));
        Assert.Equal(ProxyEnds.Directly, proxies.Ends().Of(Name("GLOBAL")));
    }

    // constant/adapters.go, AdapterType.String(): every kind the engine has at v1.19.31.
    [Theory]
    [InlineData("Direct", ProxyKind.Direct)]
    [InlineData("Reject", ProxyKind.Refusal)]
    [InlineData("RejectDrop", ProxyKind.Refusal)]
    [InlineData("Compatible", ProxyKind.EmptyGroupStandIn)]
    [InlineData("Pass", ProxyKind.PassesOn)]
    [InlineData("Dns", ProxyKind.AnswersItself)]
    [InlineData("Shadowsocks", ProxyKind.Exit)]
    [InlineData("ShadowsocksR", ProxyKind.Exit)]
    [InlineData("Snell", ProxyKind.Exit)]
    [InlineData("Socks5", ProxyKind.Exit)]
    [InlineData("Http", ProxyKind.Exit)]
    [InlineData("Vmess", ProxyKind.Exit)]
    [InlineData("Vless", ProxyKind.Exit)]
    [InlineData("Trojan", ProxyKind.Exit)]
    [InlineData("Hysteria", ProxyKind.Exit)]
    [InlineData("Hysteria2", ProxyKind.Exit)]
    [InlineData("WireGuard", ProxyKind.Exit)]
    [InlineData("Tuic", ProxyKind.Exit)]
    [InlineData("Ssh", ProxyKind.Exit)]
    [InlineData("Mieru", ProxyKind.Exit)]
    [InlineData("AnyTLS", ProxyKind.Exit)]
    [InlineData("Sudoku", ProxyKind.Exit)]
    [InlineData("Masque", ProxyKind.Exit)]
    [InlineData("TrustTunnel", ProxyKind.Exit)]
    [InlineData("ShadowQuic", ProxyKind.Exit)]
    [InlineData("OpenVPN", ProxyKind.Exit)]
    [InlineData("Tailscale", ProxyKind.Exit)]
    [InlineData("ZeroTier", ProxyKind.Exit)]
    [InlineData("EasyTier", ProxyKind.Exit)]
    [InlineData("GostRelay", ProxyKind.Exit)]

    // Neither is followed, so nothing is concluded from either: one sends a connection through the rules again,
    // the other is for rules inside rules.
    [InlineData("Rematch", ProxyKind.Unknown)]
    [InlineData("PassRule", ProxyKind.Unknown)]

    // A kind the engine may gain, in any spelling, is not taken for an exit.
    [InlineData("Unknown", ProxyKind.Unknown)]
    [InlineData("Teleport", ProxyKind.Unknown)]
    [InlineData("direct", ProxyKind.Unknown)]
    [InlineData("", ProxyKind.Unknown)]
    public void What_a_proxy_is_goes_by_a_list_of_the_engines_kinds_and_any_other_kind_is_unknown(string type, ProxyKind expected)
    {
        var proxies = ProxiesOf(Read(proxies: Changed(Proxies, answer => answer.ProxyMap()["odd"] = Proxy("odd", type))));

        Assert.Equal(expected, proxies.Find(Name("odd"))!.Kind);
    }

    [Fact]
    public void A_group_is_known_by_its_members_whatever_kind_it_says_it_is_and_one_that_spreads_connections_has_no_selection()
    {
        var proxies = ProxiesOf(Read(proxies: Changed(Proxies, answer =>
        {
            answer.ProxyMap()["Spread"] = Group("Spread", "LoadBalance", string.Empty, udp: true, "tokyo", "seattle");
            answer.ProxyMap()["Later"] = Group("Later", "Smart", "tokyo", udp: false, "tokyo");
            answer.ProxyMap()["quiet"] = Proxy("quiet", "WireGuard", udp: null);
            answer.ProxyMap()["typeless"] = new JsonObject { ["udp"] = "yes" };
        })));

        Assert.Equal((ProxyKind.Group, null, true), (proxies.Find(Name("Spread"))!.Kind, proxies.Find(Name("Spread"))!.Selected, proxies.Find(Name("Spread"))!.CarriesUdp));
        Assert.Equal(ProxyEnds.Carried, proxies.Ends().Of(Name("Spread")));
        Assert.Equal((ProxyKind.Group, Name("tokyo"), false), (proxies.Find(Name("Later"))!.Kind, proxies.Find(Name("Later"))!.Selected, proxies.Find(Name("Later"))!.CarriesUdp));

        // No word on UDP is no word: it is neither that it carries UDP nor that it does not.
        Assert.Equal((null, "proxies.quiet: WireGuard, udp: absent"), (proxies.Find(Name("quiet"))!.CarriesUdp, proxies.Find(Name("quiet"))!.EngineSays.InDetail));
        Assert.Equal((ProxyKind.Unknown, null, "proxies.typeless: no type, udp: absent"), (proxies.Find(Name("typeless"))!.Kind, proxies.Find(Name("typeless"))!.CarriesUdp, proxies.Find(Name("typeless"))!.EngineSays.InDetail));
    }

    /// <summary>Each is one more entry of the engine's map of proxies, as JSON, so that a name no test may show stays written out.</summary>
    public static TheoryData<string, string> ProxiesThatCannotBeRead => new()
    {
        { "a proxy that is not an object", """{"odd":"WireGuard"}""" },
        { "a name the model cannot hold", """{"od\u0000d":{"type":"WireGuard","udp":true}}""" },
        { "a blank name", """{" ":{"type":"WireGuard","udp":true}}""" },
        { "members that are no list", """{"odd":{"type":"Selector","all":"tokyo","now":"tokyo"}}""" },
        { "a member that is no name", """{"odd":{"type":"Selector","all":["tokyo",7],"now":"tokyo"}}""" },
        { "a member whose name the model cannot hold", """{"odd":{"type":"Selector","all":["to\nkyo"],"now":"tokyo"}}""" },
        { "a selection whose name the model cannot hold", """{"odd":{"type":"Selector","all":["tokyo"],"now":"to\u0007kyo"}}""" },
        { "a selection of another kind", """{"odd":{"type":"Selector","all":["tokyo"],"now":7}}""" },
        { "a selector without its members", """{"odd":{"type":"Selector","now":"tokyo","udp":true}}""" },
        { "a group that spreads connections, whose members are null", """{"odd":{"type":"LoadBalance","all":null,"udp":true}}""" },
    };

    // One proxy that cannot be read leaves the proxies not told: a rule may name it, and a group may be it.
    [Theory]
    [MemberData(nameof(ProxiesThatCannotBeRead))]
    public void One_proxy_that_cannot_be_read_leaves_the_proxies_not_told(string what, string entry)
    {
        var engine = Read(proxies: Changed(Proxies, answer =>
        {
            var (name, proxy) = JsonNode.Parse(entry)!.AsObject().Single();
            answer.ProxyMap()[name] = proxy!.DeepClone();
        }));

        Assert.True(!engine.Proxies.IsTold, what);
        Assert.Equal((NotUnderstood, "proxies: 12 read, and then one SwitchBoard cannot read"), (engine.Proxies.Why, engine.Proxies.EngineSays.InDetail));
    }

    [Fact]
    public void Proxies_that_are_missing_or_no_object_are_not_told()
    {
        Assert.Equal((false, NotAnswered, "proxies: absent"), (Read(proxies: Parse("{}")).Proxies.IsTold, Read(proxies: Parse("{}")).Proxies.Why, Read(proxies: Parse("{}")).Proxies.EngineSays.InDetail));
        Assert.Equal((NotUnderstood, "proxies: not an object"), (Read(proxies: Parse("""{"proxies":null}""")).Proxies.Why, Read(proxies: Parse("""{"proxies":null}""")).Proxies.EngineSays.InDetail));
        Assert.Empty(ProxiesOf(Read(proxies: Parse("""{"proxies":{}}"""))).ByName);
    }

    // The cap is reached, and one beyond it is not read in part.
    [Fact]
    public void As_many_proxies_as_the_cap_are_read_and_one_more_leaves_the_proxies_not_told()
    {
        static JsonElement Listed(int count)
        {
            var json = new StringBuilder("""{"proxies":{""");
            for (var index = 0; index < count; index++)
            {
                json.Append(index == 0 ? string.Empty : ",").Append("\"exit-").Append(index).Append("\":{\"type\":\"WireGuard\",\"udp\":true}");
            }

            return Parse(json.Append("}}").ToString());
        }

        var atTheCap = Read(proxies: Listed(MihomoTranslator.MaxProxies));
        var beyond = Read(proxies: Listed(MihomoTranslator.MaxProxies + 1));

        Assert.Equal(MihomoTranslator.MaxProxies, ProxiesOf(atTheCap).ByName.Count);
        Assert.Equal((false, LeakNotToldReason.TooMuch, "proxies: more than 16384"), (beyond.Proxies.IsTold, beyond.Proxies.Why, beyond.Proxies.EngineSays.InDetail));
    }

    // The cap is reached, and one beyond it is not read in part. The engine's own group of everything lists
    // every proxy there is, so a group may list as many as there may be proxies.
    [Fact]
    public void As_many_members_of_a_group_as_the_cap_are_read_and_one_more_leaves_the_proxies_not_told()
    {
        static JsonElement Listed(int members)
        {
            var json = new StringBuilder("""{"proxies":{"tokyo":{"type":"WireGuard","udp":true},"Big":{"type":"Selector","udp":true,"now":"tokyo","all":[""");
            for (var index = 0; index < members; index++)
            {
                json.Append(index == 0 ? string.Empty : ",").Append("\"tokyo\"");
            }

            return Parse(json.Append("]},\"after\":{\"type\":\"WireGuard\",\"udp\":true}}}").ToString());
        }

        var atTheCap = Read(proxies: Listed(MihomoTranslator.MaxMembers));
        var beyond = Read(proxies: Listed(MihomoTranslator.MaxMembers + 1));

        Assert.Equal(MihomoTranslator.MaxProxies, MihomoTranslator.MaxMembers);
        Assert.Equal(MihomoTranslator.MaxMembers, ProxiesOf(atTheCap).Find(Name("Big"))!.Members.Count);
        Assert.Equal(3, ProxiesOf(atTheCap).ByName.Count);
        Assert.Equal((false, LeakNotToldReason.TooMuch, "proxies.Big: more than 16384 members"), (beyond.Proxies.IsTold, beyond.Proxies.Why, beyond.Proxies.EngineSays.InDetail));
        Assert.All(new[] { LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch }, check =>
            Assert.Equal(LeakNotToldReason.TooMuch, Assert.IsType<LeakCheckNotTold>(LeakRules.Look(check, beyond, MachineIpv6.NoGlobalAddress)).Reason));
    }

    // ---- what is shown of the engine's words ----------------------------------------------------------------

    // SECURITY INVARIANT: the engine's words are shown to a person on a terminal and on a page. Nothing in them
    // is acted on: a control character is replaced, and one value is no longer than its bound.
    [Fact]
    public void A_value_of_the_engines_is_shown_on_one_line_without_control_characters_and_within_its_bound()
    {
        var hostile = "evil\u001b[2J\r\nrules[9]: Match,DIRECT\t" + new string('x', 400);

        var rules = RulesOf(Read(rules: Changed(Rules, answer => answer.RuleList().Insert(0, Rule("Domain", hostile, "Exit")))));

        var shown = rules[0].EngineSays.InDetail;
        Assert.StartsWith("rules[0]: Domain,evil?[2J??rules[9]: Match,DIRECT?xxx", shown, StringComparison.Ordinal);
        Assert.EndsWith("...", shown, StringComparison.Ordinal);
        Assert.Equal("rules[0]: ".Length + MihomoTranslator.MaxShown + "...".Length, shown.Length);
        Assert.DoesNotContain(shown, character => char.IsControl(character));
    }

    [Fact]
    public void A_value_is_not_cut_in_the_middle_of_a_character()
    {
        var text = new string('a', MihomoTranslator.MaxShown - 1) + "\U0001F1FA\U0001F1F8";

        var shown = MihomoTranslator.Shown(text);

        Assert.Equal(new string('a', MihomoTranslator.MaxShown - 1) + "...", shown);
        Assert.Equal("short", MihomoTranslator.Shown("short"));
        Assert.Equal(string.Empty, MihomoTranslator.Shown(string.Empty));
    }

    /// <summary>What is not text on one line: it ends a line, hides, turns text round, or is half of a character.</summary>
    private static bool IsNotShown(System.Text.Rune rune) => System.Text.Rune.GetUnicodeCategory(rune) is
        System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.Surrogate
        or System.Globalization.UnicodeCategory.PrivateUse or System.Globalization.UnicodeCategory.OtherNotAssigned
        or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator
        || rune == System.Text.Rune.ReplacementChar
        || (System.Text.Rune.GetUnicodeCategory(rune) == System.Globalization.UnicodeCategory.SpaceSeparator && rune.Value != ' ');

    private static void IsOnOneLine(string shown) =>
        Assert.True(!shown.EnumerateRunes().Any(IsNotShown), $"Not text on one line: {string.Join(' ', shown.EnumerateRunes().Where(IsNotShown).Select(rune => $"U+{rune.Value:X4}"))}");

    // SECURITY INVARIANT: "on one line" is held by what a character is, not by a list of the ones thought of. A
    // line or paragraph separator, a character that is not shown or turns text round, one for private use, one
    // that is not assigned, and half of a pair are each replaced. A character outside the first plane is kept whole.
    [Theory]
    [InlineData("\u2028", "a line separator")]
    [InlineData("\u2029", "a paragraph separator")]
    [InlineData("\u202E", "a right-to-left override")]
    [InlineData("\u2066", "a left-to-right isolate")]
    [InlineData("\u061C", "an Arabic letter mark")]
    [InlineData("\u200B", "a zero width space")]
    [InlineData("\u200D", "a zero width joiner")]
    [InlineData("\uFEFF", "a byte order mark")]
    [InlineData("\u00AD", "a soft hyphen")]
    [InlineData("\u0085", "a next line")]
    [InlineData("\u001B", "an escape")]
    [InlineData("\u007F", "a delete")]
    [InlineData("\uE000", "a character for private use")]
    [InlineData("\u0378", "a character that is not assigned")]
    [InlineData("\uFFFD", "what stands for bytes that were no text")]
    [InlineData("\u00A0", "a space that does not break")]
    [InlineData("\u3000", "an ideographic space")]
    public void A_character_that_is_not_text_on_one_line_is_replaced_whatever_it_is(string character, string what)
    {
        var shown = MihomoTranslator.Shown($"before{character}after");

        Assert.True(shown == "before?after", $"{what} was shown as {string.Join(' ', shown.Select(unit => $"U+{(int)unit:X4}"))}");
    }

    // Half of a pair is no character. It is made here, where the test runs: written into the test's own data it
    // would not come through as itself.
    [Theory]
    [InlineData(0xD800)]
    [InlineData(0xDBFF)]
    [InlineData(0xDC00)]
    [InlineData(0xDFFF)]
    public void Half_of_a_pair_of_surrogates_is_replaced_wherever_it_stands(int half)
    {
        var alone = ((char)half).ToString();

        Assert.Equal("before?after", MihomoTranslator.Shown($"before{alone}after"));
        Assert.Equal("?", MihomoTranslator.Shown(alone));
        Assert.Equal("??", MihomoTranslator.Shown(alone + alone));
        Assert.Equal("?\U0001F1EF?", MihomoTranslator.Shown($"{alone}\U0001F1EF{alone}"));
    }

    [Fact]
    public void Text_on_one_line_is_shown_as_it_is_in_any_script_and_a_character_outside_the_first_plane_is_kept_whole()
    {
        Assert.Equal("\U0001F1EF\U0001F1F5 Tokyo 01", MihomoTranslator.Shown("\U0001F1EF\U0001F1F5 Tokyo 01"));
        Assert.Equal("\u6771\u4EAC-\u30CE\u30FC\u30C9 \u00E9\u00DF \u0645\u0631\u062D\u0628\u0627", MihomoTranslator.Shown("\u6771\u4EAC-\u30CE\u30FC\u30C9 \u00E9\u00DF \u0645\u0631\u062D\u0628\u0627"));
        Assert.Equal("((Network,udp) && (DstPort,443))", MihomoTranslator.Shown("((Network,udp) && (DstPort,443))"));

        // Half of a pair beside a whole one: the whole one stays, the half does not.
        Assert.Equal("\U0001F1EF?x", MihomoTranslator.Shown("\U0001F1EF\uD83Cx"));
    }

    // SECURITY INVARIANT: every string of the engine's that reaches an answer is text on one line, the names of
    // proxies in what SwitchBoard itself says included.
    [Fact]
    public void Nothing_of_the_engines_that_reaches_an_audit_is_anything_but_text_on_one_line()
    {
        // What a name may be made of leaves out the control characters, so the name has none and the payload has one.
        const string hostile = "a\u2028b\u2029c\u202Ed\u061Ce\u200Bf\uFEFFg\u00A0h\uE000i";
        const string withControl = hostile + "\u0085\u001B[2J";
        var settings = Changed(Configs, answer =>
        {
            answer["allow-lan"] = true;
            answer["bind-address"] = withControl;
            answer["mode"] = "rule";
            answer["log-level"] = withControl;
            answer["authentication"] = new JsonArray("alice");
            answer["skip-auth-prefixes"] = new JsonArray(hostile);
            answer["lan-allowed-ips"] = new JsonArray(hostile);
            answer["lan-disallowed-ips"] = new JsonArray(hostile);
        });
        var rules = Changed(Rules, answer =>
        {
            answer.RuleList().Insert(0, Rule("Domain", withControl, hostile, disabled: true));
            answer.RuleList().Insert(1, Rule(withControl, withControl, "slow" + hostile));
            answer.RuleList().Add(Rule("Match", string.Empty, hostile));
        });
        var proxies = Changed(Proxies, answer =>
        {
            answer.ProxyMap()[hostile] = Group(hostile, withControl, "COMPATIBLE", udp: true, "COMPATIBLE");
            answer.ProxyMap()["slow" + hostile] = Proxy("slow" + hostile, withControl, udp: false);
            answer.ProxyMap()["Spare"] = Group("Spare", "Selector", hostile, udp: true, hostile, "COMPATIBLE");
        });

        var engine = Read(settings, rules, proxies, new VersionPayload { Version = "v1.19.31" + withControl });
        var audit = LeakRules.Audit(engine, MachineIpv6.NoGlobalAddress);

        IsOnOneLine(audit.EngineVersion);
        Assert.All(audit.Outcomes, outcome => IsOnOneLine(outcome.EngineSays.InDetail));
        Assert.All(audit.Findings, finding => IsOnOneLine(finding.Seen));
        Assert.All(audit.InOrder, inOrder => IsOnOneLine(inOrder.Seen));
        Assert.All(audit.CannotBeTold, notTold => IsOnOneLine(notTold.Because));
        Assert.All(RulesOf(engine), rule => IsOnOneLine(rule.EngineSays.InDetail));
        Assert.All(ProxiesOf(engine).ByName.Values, proxy => IsOnOneLine(proxy.EngineSays.InDetail));

        // The group whose name it is has no member, and is named in what SwitchBoard says of it.
        var empty = Assert.Single(audit.Findings, finding => finding.Check == LeakCheck.EmptyProxyGroups);
        Assert.Contains("'a?b?c?d?e?f?g?h?i'", empty.Seen, StringComparison.Ordinal);
    }

    // ---- the engine's answers, through to the audit ---------------------------------------------------------

    // adapter/outboundgroup/groupbase.go, GetProxies(): a group whose members are gone lists its empty fallback,
    // "COMPATIBLE" unless the configuration names another, as its one member.
    [Fact]
    public void A_group_without_a_member_as_the_engine_answers_it_is_found_and_one_that_falls_back_to_refusing_is_not()
    {
        var leaves = Read(proxies: Changed(Proxies, answer => answer.ProxyMap()["Exit"] = Group("Exit", "URLTest", "COMPATIBLE", udp: true, "COMPATIBLE")));
        var refuses = Read(proxies: Changed(Proxies, answer => answer.ProxyMap()["Exit"] = Group("Exit", "URLTest", "REJECT", udp: true, "REJECT")));

        var finding = Assert.IsType<LeakFinding>(LeakRules.Look(LeakCheck.EmptyProxyGroups, leaves, MachineIpv6.NoGlobalAddress));

        Assert.Equal((LeakFindingKind.EmptyProxyGroupInUse, "Proxy group 'Exit' has no member."), (finding.Kind, finding.Seen));
        Assert.Equal("proxies.Exit: URLTest, udp: true, all: COMPATIBLE, now: COMPATIBLE", finding.EngineSays.InDetail);
        Assert.IsType<LeakCheckInOrder>(LeakRules.Look(LeakCheck.EmptyProxyGroups, refuses, MachineIpv6.NoGlobalAddress));
    }

    // tunnel/tunnel.go, match(): a rule whose proxy says it carries no UDP is passed over, and what no rule
    // takes goes to "DIRECT". adapter/adapter.go: that word is the "udp" of the proxy the rule names.
    [Fact]
    public void Udp_that_can_leave_directly_is_found_from_the_engines_own_answers_and_a_refusing_rule_before_the_final_match_ends_it()
    {
        var withoutUdp = Changed(Proxies, answer =>
        {
            answer.ProxyMap()["tokyo"]!["udp"] = false;
            answer.ProxyMap()["Exit"]!["udp"] = false;
        });
        var refusing = Changed(Rules, answer => answer.RuleList().Insert(4, Rule("Network", "udp", "REJECT")));
        var refusingAfter = Changed(Rules, answer => answer.RuleList().Add(Rule("Network", "udp", "REJECT")));

        var finding = Assert.IsType<LeakFinding>(LeakRules.Look(LeakCheck.Udp, Read(proxies: withoutUdp), MachineIpv6.NoGlobalAddress));

        Assert.Equal(LeakFindingKind.UdpCanLeaveDirect, finding.Kind);
        Assert.Equal("rules[4]: Match,Exit; proxies.Exit: Selector, udp: false, all: tokyo, seattle, DIRECT, now: tokyo", finding.EngineSays.InDetail);
        Assert.Equal(
            "The rule at index 4 refuses the UDP that no earlier rule takes.",
            Assert.IsType<LeakCheckInOrder>(LeakRules.Look(LeakCheck.Udp, Read(rules: refusing, proxies: withoutUdp), MachineIpv6.NoGlobalAddress)).Seen);

        // After a final match that takes UDP nothing is reached, so a refusing rule there changes nothing.
        Assert.IsType<LeakCheckInOrder>(LeakRules.Look(LeakCheck.Udp, Read(rules: refusingAfter), MachineIpv6.NoGlobalAddress));
        Assert.Equal(
            "Every proxy that a rule in force names carries UDP now, and the rule at index 4 takes the UDP that no earlier rule matched.",
            Assert.IsType<LeakCheckInOrder>(LeakRules.Look(LeakCheck.Udp, Read(rules: refusingAfter), MachineIpv6.NoGlobalAddress)).Seen);
    }

    /// <summary>Everything a reading holds that could be shown, and the audit made from it, as one text.</summary>
    private static string Everything(RunningEngine engine)
    {
        var audit = LeakRules.Audit(engine, MachineIpv6.GlobalAddressOn("en0"));
        var rules = engine.Rules.TryGet(out var listed) ? listed.Select(rule => rule.EngineSays.InDetail) : [];
        var proxies = engine.Proxies.TryGet(out var known) ? known.ByName.Values.Select(proxy => proxy.EngineSays.InDetail) : [];
        string[] told =
        [
            engine.Version, engine.Mode.EngineSays.InDetail, engine.Ipv6.EngineSays.InDetail, engine.DebugLogLevel.EngineSays.InDetail, engine.Rules.EngineSays.InDetail, engine.Proxies.EngineSays.InDetail,
            engine.Tunnel.Enabled.EngineSays.InDetail, engine.Tunnel.SetsRoutes.EngineSays.InDetail, engine.Tunnel.HasIpv6Address.EngineSays.InDetail, engine.Tunnel.ForwardsIcmpEcho.EngineSays.InDetail,
            engine.Inbound.OpenPorts.EngineSays.InDetail, engine.Inbound.OtherMachinesMayConnect.EngineSays.InDetail, engine.Inbound.EveryOtherMachineAuthenticates.EngineSays.InDetail, engine.Inbound.OtherServers.EngineSays.InDetail,
            .. engine.Inbound.OtherServers.TryGet(out var servers) ? servers : [],
        ];

        return string.Join('\n', [.. told, .. rules, .. proxies, JsonSerializer.Serialize(audit.Outcomes.Select(outcome => (object)outcome))]);
    }

    /// <summary>Two proxies are the same when everything of them is, their members one by one.</summary>
    private static readonly IEqualityComparer<RunningProxy?> Same = EqualityComparer<RunningProxy?>.Create((left, right) =>
        left is not null
        && right is not null
        && (left.Name, left.Kind, left.CarriesUdp, left.Selected, left.EngineSays.InDetail) == (right.Name, right.Kind, right.CarriesUdp, right.Selected, right.EngineSays.InDetail)
        && left.Members.SequenceEqual(right.Members));
}
