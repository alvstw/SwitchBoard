using System.Net;
using System.Net.Http.Headers;
using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using static SwitchBoard.Network.Mihomo.Tests.EngineAnswers;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// What an engine's answer holds that cannot be read as text: half of a pair of surrogates, bytes that are no
/// UTF-8, and an answer in a character set that is not UTF-8. None of it may throw out of the adapter. Text that
/// cannot be read is not understood, and an answer in another character set is an engine that could not be read.
/// </summary>
public sealed class EngineTextThatCannotBeReadTests
{
    /// <summary>What stands in an answer below where the text that cannot be read goes.</summary>
    private const string Here = "@@";

    /// <summary>The ways text cannot be read: as JSON writes half of a pair, either half, and as bytes that are no UTF-8.</summary>
    public enum Unreadable
    {
        HighSurrogateAlone,
        LowSurrogateAlone,
        BytesThatAreNoUtf8,
    }

    private static byte[] Written(string answer, Unreadable how)
    {
        Assert.Contains(Here, answer, StringComparison.Ordinal);
        return how switch
        {
            Unreadable.HighSurrogateAlone => Encoding.UTF8.GetBytes(answer.Replace(Here, "\\ud800", StringComparison.Ordinal)),
            Unreadable.LowSurrogateAlone => Encoding.UTF8.GetBytes(answer.Replace(Here, "x\\udc00", StringComparison.Ordinal)),
            _ => [.. answer.Split(Here).SelectMany((part, index) => index == 0 ? Encoding.UTF8.GetBytes(part) : [0xFF, 0xFE, .. Encoding.UTF8.GetBytes(part)])],
        };
    }

    /// <summary>A controller that answers one path with the bytes a test gives it, and every other as an engine in order does.</summary>
    private static StubHandler Controller(string path, byte[] body, string contentType = "application/json") => new(request =>
    {
        var asked = request.RequestUri!.AbsolutePath;
        var content = new ByteArrayContent(asked == path ? body : Encoding.UTF8.GetBytes(Ordinary(asked)));
        Assert.True(content.Headers.TryAddWithoutValidation("Content-Type", asked == path ? contentType : "application/json"));
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    });

    private static string Ordinary(string path) => path switch
    {
        "/version" => EngineAnswers.Version,
        "/configs" => Configs,
        "/rules" => Rules,
        "/proxies" => Proxies,
        _ => throw new Xunit.Sdk.XunitException($"The adapter asked for {path}."),
    };

    private static string Settings(params (string Written, string Becomes)[] changes) =>
        changes.Aggregate(Configs, (answer, change) =>
        {
            Assert.Contains(change.Written, answer, StringComparison.Ordinal);
            return answer.Replace(change.Written, change.Becomes, StringComparison.Ordinal);
        });

    private static string Changed(string answer, string written, string becomes)
    {
        Assert.Contains(written, answer, StringComparison.Ordinal);
        return answer.Replace(written, becomes, StringComparison.Ordinal);
    }

    private static readonly (string, string) LanAllowed = ("\"allow-lan\": false", "\"allow-lan\": true");

    /// <summary>Every place in the engine's answers where the translator reads text, with the checks that turn on it.</summary>
    public static TheoryData<string, string, string, LeakCheck[]> WhereTextIsRead
    {
        get
        {
            var rows = new TheoryData<string, string, string, LeakCheck[]>();
            void Add(string what, string path, string answer, params LeakCheck[] turnOnIt) => rows.Add(what, path, answer, turnOnIt);

            Add("the routing mode", "/configs", Settings(("\"mode\": \"rule\"", $"\"mode\": \"{Here}\"")), LeakCheck.RoutingMode, LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce);
            Add("the log level", "/configs", Settings(("\"log-level\": \"info\"", $"\"log-level\": \"{Here}\"")), LeakCheck.LogLevel);
            Add("the bind address", "/configs", Settings(LanAllowed, ("\"bind-address\": \"*\"", $"\"bind-address\": \"{Here}\"")), LeakCheck.InboundPorts);
            Add("a source that is let in", "/configs", Settings(LanAllowed, ("\"lan-allowed-ips\": [\"0.0.0.0/0\", \"::/0\"]", $"\"lan-allowed-ips\": [\"{Here}\"]")), LeakCheck.InboundPorts);
            Add("a source that is refused", "/configs", Settings(LanAllowed, ("\"lan-disallowed-ips\": null", $"\"lan-disallowed-ips\": [\"{Here}\"]")), LeakCheck.InboundPorts);
            Add(
                "a source that is let in without a password",
                "/configs",
                Settings(LanAllowed, ("\"authentication\": null, \"skip-auth-prefixes\": null", $"\"authentication\": [\"alice\"], \"skip-auth-prefixes\": [\"{Here}\"]")),
                LeakCheck.InboundPorts);
            Add("a user name", "/configs", Settings(LanAllowed, ("\"authentication\": null", $"\"authentication\": [\"{Here}\"]")), LeakCheck.InboundPorts);
            Add("the tunnel's IPv6 address", "/configs", Settings(("\"inet6-address\": [\"fdfe:dcba:9876::1/126\"]", $"\"inet6-address\": [\"{Here}\"]")), LeakCheck.Ipv6);
            Add("the address of the Shadowsocks server", "/configs", Settings(("\"ss-config\": \"\"", $"\"ss-config\": \"{Here}\"")), LeakCheck.InboundServers);
            Add("the address of the VMess server", "/configs", Settings(("\"vmess-config\": \"\"", $"\"vmess-config\": \"{Here}\"")), LeakCheck.InboundServers);
            Add("a rule's kind", "/rules", Changed(Rules, "\"type\": \"GeoIP\"", $"\"type\": \"{Here}\""), LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce);
            Add("a rule's payload", "/rules", Changed(Rules, "\"payload\": \"LAN\"", $"\"payload\": \"{Here}\""), LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce);
            Add("the proxy a rule names", "/rules", Changed(Rules, "\"proxy\": \"DIRECT\", \"size\": 14", $"\"proxy\": \"{Here}\", \"size\": 14"), LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce);
            Add("a proxy's name", "/proxies", Changed(Proxies, "\"office\": {", $"\"{Here}\": {{"), LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch);
            Add("a proxy's kind", "/proxies", Changed(Proxies, "\"type\": \"WireGuard\"", $"\"type\": \"{Here}\""), LeakCheck.Udp);
            Add("a group's member", "/proxies", Changed(Proxies, "\"all\": [\"office\", \"DIRECT\"]", $"\"all\": [\"{Here}\", \"DIRECT\"]"), LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch);
            Add("the member a group uses", "/proxies", Changed(Proxies, "\"now\": \"office\"", $"\"now\": \"{Here}\""), LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch);
            return rows;
        }
    }

    public static TheoryData<string, string, string, LeakCheck[], Unreadable> WhereTextIsReadAndHowItCannotBe
    {
        get
        {
            var rows = new TheoryData<string, string, string, LeakCheck[], Unreadable>();
            foreach (var row in WhereTextIsRead)
            {
                foreach (var how in Enum.GetValues<Unreadable>())
                {
                    rows.Add((string)row[0], (string)row[1], (string)row[2], (LeakCheck[])row[3], how);
                }
            }

            return rows;
        }
    }

    // SECURITY INVARIANT: nothing an engine's answer holds throws out of the adapter. Text that cannot be read is
    // not understood: the reading is made, and no check that turns on that text is in order.
    [Theory]
    [MemberData(nameof(WhereTextIsReadAndHowItCannotBe))]
    public async Task Text_that_cannot_be_read_is_not_understood_wherever_the_translator_reads_text(string what, string path, string answer, LeakCheck[] turnOnIt, Unreadable how)
    {
        var read = await Controller(path, Written(answer, how)).CreateGateway().ReadRunningAsync(CancellationToken.None);

        Assert.True(read.IsSuccess, $"With {what} unreadable, the engine was said to be unavailable: {(read.IsFailure ? read.Error.Message : null)}");
        var audit = LeakRules.Audit(read.Value, MachineIpv6.NoGlobalAddress);
        Assert.True(
            !audit.InOrder.Any(inOrder => turnOnIt.Contains(inOrder.Check)),
            $"With {what} unreadable, a check that turns on it is in order: {string.Join(", ", audit.InOrder.Select(inOrder => inOrder.Check).Intersect(turnOnIt))}.");

        // What is shown of it is text still: no half of a pair, and nothing that stands for bytes that were none.
        var shown = string.Join('\n', audit.Outcomes.Select(outcome => outcome.EngineSays.InDetail));
        Assert.DoesNotContain(shown, character => char.IsSurrogate(character) || character == '�');
    }

    [Theory]
    [InlineData(Unreadable.HighSurrogateAlone)]
    [InlineData(Unreadable.LowSurrogateAlone)]
    [InlineData(Unreadable.BytesThatAreNoUtf8)]
    public async Task Text_that_cannot_be_read_leaves_what_holds_it_not_understood_and_never_the_good_answer(Unreadable how)
    {
        async Task<RunningEngine> ReadAsync(string what)
        {
            var row = WhereTextIsRead.Single(candidate => (string)candidate[0] == what);
            return (await Controller((string)row[1], Written((string)row[2], how)).CreateGateway().ReadRunningAsync(CancellationToken.None)).Value;
        }

        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the routing mode")).Mode.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the log level")).DebugLogLevel.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the bind address")).Inbound.OtherMachinesMayConnect.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("a user name")).Inbound.EveryOtherMachineAuthenticates.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the tunnel's IPv6 address")).Tunnel.HasIpv6Address.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("a rule's kind")).Rules.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("a rule's payload")).Rules.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the proxy a rule names")).Rules.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("a proxy's name")).Proxies.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("a group's member")).Proxies.Why);
        Assert.Equal(LeakNotToldReason.NotUnderstood, (await ReadAsync("the member a group uses")).Proxies.Why);

        // A source that cannot be read is not known to be this Mac's, so not every other machine is asked for a password.
        Assert.True((await ReadAsync("a source that is let in without a password")).Inbound.EveryOtherMachineAuthenticates.Is(false));

        // A server whose address is set runs, whatever the address is. It is never taken for one that is not set.
        Assert.Equal(["Shadowsocks"], (await ReadAsync("the address of the Shadowsocks server")).Inbound.OtherServers.TryGet(out var servers) ? servers : null);
        Assert.Equal(["VMess"], (await ReadAsync("the address of the VMess server")).Inbound.OtherServers.TryGet(out servers) ? servers : null);

        // A proxy whose kind cannot be read is of no kind SwitchBoard knows, and nothing is concluded from it.
        var proxies = (await ReadAsync("a proxy's kind")).Proxies.TryGet(out var listed) ? listed : null;
        Assert.Equal(ProxyKind.Unknown, proxies!.ByName.Values.Single(proxy => proxy.Name.Value == "office").Kind);
    }

    /// <summary>A name in the rules or the proxies, where the translator reads names as they are written.</summary>
    public static TheoryData<string, string, string, LeakCheck[]> WhereANameIsCompared => new()
    {
        { "a field of the rules' answer", "/rules", Changed(Rules, "\"rules\": [", $"\"{Here}\": 1, \"rules\": ["), [LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce] },
        { "a field of a rule", "/rules", Changed(Rules, "\"index\": 1,", $"\"index\": 1, \"{Here}\": 1,"), [LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce] },
        { "a field of what a rule says of being switched off", "/rules", Changed(Rules, "\"hitCount\": 12,", $"\"hitCount\": 12, \"{Here}\": 1,"), [LeakCheck.Udp, LeakCheck.FinalMatch, LeakCheck.RulesInForce] },
        { "a field of the proxies' answer", "/proxies", Changed(Proxies, "\"proxies\": {", $"\"{Here}\": 1, \"proxies\": {{"), [LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch] },
        { "a field of a proxy", "/proxies", Changed(Proxies, "\"name\": \"office\",", $"\"name\": \"office\", \"{Here}\": 1,"), [LeakCheck.Udp, LeakCheck.EmptyProxyGroups, LeakCheck.FinalMatch] },
    };

    // SECURITY INVARIANT: in the rules and the proxies the name of a field is compared as it is written, and a
    // name written with an escape is not undone to see what it spells, half of a pair or not: what holds it is
    // not understood. No field hides behind another spelling of its name, and nothing throws.
    [Theory]
    [MemberData(nameof(WhereANameIsCompared))]
    public async Task A_name_written_with_an_escape_in_the_rules_or_the_proxies_leaves_what_holds_it_not_understood(string what, string path, string answer, LeakCheck[] turnOnIt)
    {
        foreach (var written in new[] { Written(answer, Unreadable.HighSurrogateAlone), Written(answer, Unreadable.LowSurrogateAlone), Encoding.UTF8.GetBytes(answer.Replace(Here, "typ\\u0065", StringComparison.Ordinal)) })
        {
            var read = await Controller(path, written).CreateGateway().ReadRunningAsync(CancellationToken.None);

            Assert.True(read.IsSuccess, what);
            var audit = LeakRules.Audit(read.Value, MachineIpv6.NoGlobalAddress);
            Assert.True(!audit.InOrder.Any(inOrder => turnOnIt.Contains(inOrder.Check)), $"With the name of {what} written with an escape, a check that turns on what holds it is in order.");
            Assert.All(turnOnIt, check => Assert.Contains(audit.CannotBeTold, notTold => notTold.Check == check && notTold.Reason == LeakNotToldReason.NotUnderstood));
        }

        // A name of bytes that are no UTF-8 is the name of no field SwitchBoard reads, and is passed over.
        var bytes = await Controller(path, Written(answer, Unreadable.BytesThatAreNoUtf8)).CreateGateway().ReadRunningAsync(CancellationToken.None);
        Assert.True(bytes.IsSuccess, what);
        Assert.Equal(LeakRules.Checks.Count - 2, LeakRules.Audit(bytes.Value, MachineIpv6.NoGlobalAddress).InOrder.Count());
    }

    // A rule that is switched off is not read as one in force because the engine spelled the field another way.
    [Fact]
    public async Task A_rule_that_says_it_is_switched_off_under_a_name_written_with_an_escape_is_not_read_as_in_force()
    {
        var hidden = Changed(Rules, "\"extra\": { \"disabled\": false, \"hitCount\": 0", "\"extr\\u0061\": { \"disabled\": true, \"hitCount\": 0");

        var read = (await Controller("/rules", Encoding.UTF8.GetBytes(hidden)).CreateGateway().ReadRunningAsync(CancellationToken.None)).Value;

        Assert.Equal((false, LeakNotToldReason.NotUnderstood, "rules[1]: not a rule SwitchBoard can read"), (read.Rules.IsTold, read.Rules.Why, read.Rules.EngineSays.InDetail));
    }

    /// <summary>A name among the settings, where the translator looks a field up by its name.</summary>
    public static TheoryData<string, string> WhereASettingIsLookedUp => new()
    {
        { "before the others", Settings(("\"port\": 0,", $"\"{Here}\": 1, \"port\": 0,")) },
        { "among the others", Settings(("\"mode\": \"rule\"", $"\"{Here}\": 1, \"mode\": \"rule\"")) },
        { "after the others", Settings(("\"disable-keep-alive\": false", $"\"disable-keep-alive\": false, \"{Here}\": 1")) },
        { "in the tunnel, before the others", Settings(("\"enable\": true, \"device\"", $"\"{Here}\": 1, \"enable\": true, \"device\"")) },
        { "in the tunnel, after the others", Settings(("\"file-descriptor\": 0", $"\"file-descriptor\": 0, \"{Here}\": 1")) },
        { "in the TUIC server, before the others", Settings(("\"tuic-server\": { \"enable\": false", $"\"tuic-server\": {{ \"{Here}\": 1, \"enable\": false")) },
        { "in the TUIC server, after the others", Settings(("\"mux-option\": { \"brutal\": { \"enabled\": false } }", $"\"mux-option\": {{ \"brutal\": {{ \"enabled\": false }} }}, \"{Here}\": 1")) },
    };

    // Among the settings a field is looked up by its name. A name that cannot be read as text is the name of no
    // field SwitchBoard reads: wherever it stands, nothing throws, and every setting is read as it is written.
    [Theory]
    [MemberData(nameof(WhereASettingIsLookedUp))]
    public async Task A_name_that_cannot_be_read_among_the_settings_never_throws_and_hides_no_setting(string where, string answer)
    {
        foreach (var how in Enum.GetValues<Unreadable>())
        {
            var read = await Controller("/configs", Written(answer, how)).CreateGateway().ReadRunningAsync(CancellationToken.None);

            Assert.True(read.IsSuccess, where);
            var audit = LeakRules.Audit(read.Value, MachineIpv6.NoGlobalAddress);
            Assert.Empty(audit.Findings);
            Assert.True(audit.InOrder.Count() == LeakRules.Checks.Count - 2, $"With a name that cannot be read {where}, a setting was not read: {string.Join(", ", audit.CannotBeTold.Select(notTold => notTold.Check))}");
        }
    }

    // What such a name stands beside is still what the engine said: a setting that makes a finding is found.
    [Theory]
    [InlineData(Unreadable.HighSurrogateAlone)]
    [InlineData(Unreadable.LowSurrogateAlone)]
    [InlineData(Unreadable.BytesThatAreNoUtf8)]
    public async Task A_name_that_cannot_be_read_among_the_settings_does_not_keep_a_finding_from_being_made(Unreadable how)
    {
        var answer = Settings(LanAllowed, ("\"disable-keep-alive\": false", $"\"disable-keep-alive\": false, \"{Here}\": 1"), ("\"mode\": \"rule\"", "\"mode\": \"global\""));

        var read = (await Controller("/configs", Written(answer, how)).CreateGateway().ReadRunningAsync(CancellationToken.None)).Value;

        var audit = LeakRules.Audit(read, MachineIpv6.NoGlobalAddress);
        Assert.Equal([LeakFindingKind.RulesNotApplied, LeakFindingKind.InboundOpen], audit.Findings.Select(finding => finding.Kind));
    }

    // The version is read into a typed answer, as the status is. Text that cannot be read there is an answer that
    // cannot be read, and never an exception.
    [Theory]
    [InlineData(Unreadable.HighSurrogateAlone)]
    [InlineData(Unreadable.LowSurrogateAlone)]
    [InlineData(Unreadable.BytesThatAreNoUtf8)]
    public async Task Text_that_cannot_be_read_in_an_answer_the_status_is_made_of_is_an_engine_that_could_not_be_read(Unreadable how)
    {
        var version = Written($$"""{"meta":true,"version":"{{Here}}"}""", how);
        var device = Written(Settings(("\"device\": \"utun8\"", $"\"device\": \"{Here}\"")), how);
        var group = Written(Changed(Proxies, "\"now\": \"office\"", $"\"now\": \"{Here}\""), how);

        Assert.IsType<EngineUnavailableError>((await Controller("/version", version).CreateGateway().ReadRunningAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await Controller("/version", version).CreateGateway().GetStatusAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await Controller("/configs", device).CreateGateway().GetStatusAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await new MihomoProxyGroupRepository(Controller("/proxies", group).CreateClient()).GetListAsync(CancellationToken.None)).Error);
    }

    // ---- an answer in another character set ------------------------------------------------------------------

    /// <summary>Every call of the adapter that reads what the controller answers, each with the path it asks.</summary>
    private static readonly Dictionary<string, (string Path, Func<MihomoApiClient, Task<UnitResult<Error>>> Ask)> CallsThatReadAnAnswer = new()
    {
        [nameof(MihomoApiClient.GetVersionAsync)] = ("/version", async api => (await api.GetVersionAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
        [nameof(MihomoApiClient.GetConfigAsync)] = ("/configs", async api => (await api.GetConfigAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
        [nameof(MihomoApiClient.GetProxiesAsync)] = ("/proxies", async api => (await api.GetProxiesAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
        [nameof(MihomoApiClient.ReadConfigAsync)] = ("/configs", async api => (await api.ReadConfigAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
        [nameof(MihomoApiClient.ReadRulesAsync)] = ("/rules", async api => (await api.ReadRulesAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
        [nameof(MihomoApiClient.ReadProxiesAsync)] = ("/proxies", async api => (await api.ReadProxiesAsync(CancellationToken.None)).Bind(_ => UnitResult.Success<Error>())),
    };

    // The two calls that are left read nothing of what the controller answers: they go by its status alone.
    [Fact]
    public void Every_call_of_the_adapter_that_reads_an_answer_is_tried_in_another_character_set()
    {
        var calls = typeof(MihomoApiClient)
            .GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.DeclaredOnly)
            .Select(method => method.Name)
            .Except([nameof(MihomoApiClient.SelectProxyAsync), nameof(MihomoApiClient.TestDelayAsync)]);

        Assert.Equal(calls.Order(StringComparer.Ordinal), CallsThatReadAnAnswer.Keys.Order(StringComparer.Ordinal));
    }

    // SECURITY INVARIANT: an answer is read as UTF-8, which is what the engine writes, and as nothing else. One
    // that names another character set, one the runtime knows or one it does not, is an engine that could not be
    // read. It is never an exception, for any call the adapter makes.
    [Theory]
    [InlineData(nameof(MihomoApiClient.GetVersionAsync))]
    [InlineData(nameof(MihomoApiClient.GetConfigAsync))]
    [InlineData(nameof(MihomoApiClient.GetProxiesAsync))]
    [InlineData(nameof(MihomoApiClient.ReadConfigAsync))]
    [InlineData(nameof(MihomoApiClient.ReadRulesAsync))]
    [InlineData(nameof(MihomoApiClient.ReadProxiesAsync))]
    public async Task An_answer_in_another_character_set_is_an_engine_that_could_not_be_read(string call)
    {
        var (path, ask) = CallsThatReadAnAnswer[call];
        foreach (var charset in new[] { "bogus", "utf-7", "utf-16", "iso-8859-1", "\"bogus\"", "utf-8x" })
        {
            var controller = Controller(path, Encoding.UTF8.GetBytes(Ordinary(path)), $"application/json; charset={charset}");

            var answer = await ask(controller.CreateClient());

            Assert.True(answer.IsFailure, $"{call} read an answer that says it is in {charset}.");
            Assert.Equal(new EngineUnavailableError("The engine answered in a character set SwitchBoard does not read."), answer.Error);
        }

        foreach (var contentType in new[] { "application/json", "application/json; charset=utf-8", "application/json; charset=UTF-8", "application/json; charset=\"utf-8\"", "application/json;charset=utf-8" })
        {
            var controller = Controller(path, Encoding.UTF8.GetBytes(Ordinary(path)), contentType);

            Assert.True((await ask(controller.CreateClient())).IsSuccess, $"{call} did not read an answer sent as {contentType}.");
        }
    }

    [Theory]
    [InlineData("bogus")]
    [InlineData("utf-7")]
    public async Task An_answer_in_another_character_set_makes_the_status_the_groups_and_the_audit_unavailable(string charset)
    {
        static HttpContent Json(string body, string charset)
        {
            var content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
            content.Headers.ContentType = MediaTypeHeaderValue.Parse($"application/json; charset={charset}");
            return content;
        }

        var everyAnswer = new StubHandler(request => new HttpResponseMessage(HttpStatusCode.OK) { Content = Json(Ordinary(request.RequestUri!.AbsolutePath), charset) });

        Assert.IsType<EngineUnavailableError>((await everyAnswer.CreateGateway().GetStatusAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await everyAnswer.CreateGateway().ReadRunningAsync(CancellationToken.None)).Error);
        Assert.IsType<EngineUnavailableError>((await new MihomoProxyGroupRepository(everyAnswer.CreateClient()).GetListAsync(CancellationToken.None)).Error);

        // One of the four reads of the audit is enough.
        foreach (var path in new[] { "/version", "/configs", "/rules", "/proxies" })
        {
            var one = Controller(path, Encoding.UTF8.GetBytes(Ordinary(path)), $"application/json; charset={charset}");
            Assert.IsType<EngineUnavailableError>((await one.CreateGateway().ReadRunningAsync(CancellationToken.None)).Error);
        }
    }
}
