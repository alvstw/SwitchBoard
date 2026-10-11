using System.Net;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Mihomo.Connectivity;

namespace SwitchBoard.Network.Mihomo.Tests.Connectivity;

/// <summary>
/// The probes that only the engine can answer, against a stand-in for its controller. Nothing here reaches an
/// engine or the Internet: the pages are names in a request the stand-in receives.
/// </summary>
public sealed class EngineProbeTests
{
    private const string Listing = """
        {"proxies":{
          "GLOBAL":{"type":"Selector","now":"paris","all":["Exit","Auto","tokyo","seattle","paris","DIRECT","REJECT"]},
          "Exit":{"type":"Selector","now":"Auto","all":["Auto","tokyo","seattle","DIRECT","REJECT"]},
          "Auto":{"type":"Fallback","now":"tokyo","all":["tokyo","seattle"]},
          "Local":{"type":"Selector","now":"DIRECT","all":["DIRECT","REJECT"]},
          "tokyo":{"type":"Shadowsocks"},
          "seattle":{"type":"Vmess"},
          "paris":{"type":"Trojan"},
          "DIRECT":{"type":"Direct"},
          "REJECT":{"type":"Reject"}}}
        """;

    private static readonly string[] Pages = [.. MonitorOptions.AgreedPages];

    /// <summary>A controller that lists the proxies above and answers each test of a proxy as the test says.</summary>
    private static StubHandler Controller(Func<string, string, HttpStatusCode> test, string listing = Listing, HttpStatusCode listed = HttpStatusCode.OK) => new(request =>
    {
        var path = request.RequestUri!.AbsolutePath;
        if (path == "/proxies")
        {
            return new HttpResponseMessage(listed) { Content = new StringContent(listing, Encoding.UTF8, "application/json") };
        }

        var query = System.Web.HttpUtility.ParseQueryString(request.RequestUri.Query);
        var proxy = Uri.UnescapeDataString(path.Split('/')[2]);
        var status = test(proxy, query["url"]!);
        return new HttpResponseMessage(status) { Content = new StringContent(status == HttpStatusCode.OK ? """{"delay":42}""" : """{"message":"An error occurred in the delay test"}""") };
    });

    private static EngineExits Exits(StubHandler controller, MonitorOptions? options = null) =>
        new(controller.CreateClient(), Microsoft.Extensions.Options.Options.Create(options ?? new MonitorOptions()));

    private static IEnumerable<string> Tested(StubHandler controller) =>
        controller.Requests.Where(request => request.Target.Contains("/delay?", StringComparison.Ordinal)).Select(request => Uri.UnescapeDataString(new Uri(request.Target).AbsolutePath.Split('/')[2]));

    // ---- the one new call ---------------------------------------------------------------------------------------

    [Fact]
    public async Task A_test_of_a_proxy_is_one_get_that_names_the_proxy_the_page_and_how_long_to_wait()
    {
        var controller = StubHandler.Json(HttpStatusCode.OK, """{"delay":42}""");

        var cameBack = await controller.CreateClient().TestDelayAsync("tokyo", new Uri(Pages[0]), TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.True(cameBack.Value);
        var request = Assert.Single(controller.Requests);
        Assert.Equal(HttpMethod.Get, request.Method);
        Assert.Equal("http://127.0.0.1:9090/proxies/tokyo/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000", request.Target);
        Assert.Null(request.Body);
    }

    // SECURITY INVARIANT: a name can never address another controller route, and neither can a page.
    [Theory]
    [InlineData("US West", "http://127.0.0.1:9090/proxies/US%20West/delay?")]
    [InlineData("a/b", "http://127.0.0.1:9090/proxies/a%2Fb/delay?")]
    [InlineData("../../configs", "http://127.0.0.1:9090/proxies/..%2F..%2Fconfigs/delay?")]
    [InlineData("x?url=http://elsewhere", "http://127.0.0.1:9090/proxies/x%3Furl%3Dhttp%3A%2F%2Felsewhere/delay?")]
    [InlineData("x#frag", "http://127.0.0.1:9090/proxies/x%23frag/delay?")]
    public async Task A_proxy_name_can_never_address_another_controller_route(string proxy, string expectedStart)
    {
        var controller = StubHandler.Json(HttpStatusCode.OK, """{"delay":42}""");

        await controller.CreateClient().TestDelayAsync(proxy, new Uri("https://example.test/a?b=c&timeout=1#d"), TimeSpan.FromSeconds(5), CancellationToken.None);

        var target = Assert.Single(controller.Requests).Target;
        Assert.StartsWith(expectedStart, target, StringComparison.Ordinal);
        Assert.EndsWith("url=https%3A%2F%2Fexample.test%2Fa%3Fb%3Dc%26timeout%3D1%23d&timeout=5000", target, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, true)]
    [InlineData(HttpStatusCode.ServiceUnavailable, false)]
    [InlineData(HttpStatusCode.GatewayTimeout, false)]
    [InlineData(HttpStatusCode.RequestTimeout, false)]
    [InlineData(HttpStatusCode.NotFound, false)]
    public async Task What_the_engine_says_about_the_page_is_an_answer_about_the_proxy(HttpStatusCode status, bool expected)
    {
        var cameBack = await StubHandler.Status(status).CreateClient().TestDelayAsync("tokyo", new Uri(Pages[0]), TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.Equal(expected, cameBack.Value);
    }

    // An engine that cannot be asked has said nothing about the proxy. Taking it for a dead exit would blame
    // the exits for a fault in the engine.
    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.BadRequest)]
    public async Task An_engine_that_does_not_serve_the_test_has_said_nothing_about_the_proxy(HttpStatusCode status)
    {
        var refused = await StubHandler.Status(status).CreateClient().TestDelayAsync("tokyo", new Uri(Pages[0]), TimeSpan.FromSeconds(5), CancellationToken.None);
        var unreachable = await StubHandler.Throws(new HttpRequestException("refused")).CreateClient().TestDelayAsync("tokyo", new Uri(Pages[0]), TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.True(refused.IsFailure);
        Assert.True(unreachable.IsFailure);
    }

    // The engine is told to give up before this client would, so that a slow page is the engine's answer and
    // never looks like the engine not answering.
    [Theory]
    [InlineData(5, 5, 4000)]
    [InlineData(5, 30, 5000)]
    [InlineData(60, 100, 30000)]
    [InlineData(0, 100, 500)]
    public async Task The_engine_is_given_less_time_than_the_client_allows_itself(int patience, int clientTimeout, int expected)
    {
        var controller = StubHandler.Json(HttpStatusCode.OK, """{"delay":42}""");
        using var http = new HttpClient(controller) { BaseAddress = new Uri("http://127.0.0.1:9090/"), Timeout = TimeSpan.FromSeconds(clientTimeout) };

        await new MihomoApiClient(http).TestDelayAsync("tokyo", new Uri(Pages[0]), TimeSpan.FromSeconds(patience), CancellationToken.None);

        Assert.EndsWith($"&timeout={expected}", Assert.Single(controller.Requests).Target, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the call that tests a whole group is never made. On that call the engine clears a
    // selection a person fixed on a group that chooses by itself, and forgets what the others had selected.
    [Fact]
    public async Task No_probe_ever_asks_the_engine_to_test_a_whole_group()
    {
        var controller = Controller((_, _) => HttpStatusCode.ServiceUnavailable);
        var exits = Exits(controller);

        await new ExitSelectedProbe(exits).AskAsync(CancellationToken.None);
        await new ExitAnyProbe(exits).AskAsync(CancellationToken.None);
        await new DirectEngineProbe(exits).AskAsync(CancellationToken.None);

        Assert.NotEmpty(controller.Requests);
        Assert.All(controller.Requests, request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.DoesNotContain("/group/", request.Target, StringComparison.Ordinal);
            Assert.True(request.Target == "http://127.0.0.1:9090/proxies" || request.Target.Contains("/delay?url=https%3A%2F%2F", StringComparison.Ordinal), request.Target);
        });
        Assert.DoesNotContain(Tested(controller), proxy => proxy is "Exit" or "Auto" or "Local" or "GLOBAL" or "REJECT");
    }

    // ---- which exits ---------------------------------------------------------------------------------------------

    [Fact]
    public async Task The_exits_in_use_are_the_proxies_the_groups_end_at_now_followed_through_groups_inside_groups()
    {
        var listed = await Exits(Controller((_, _) => HttpStatusCode.OK)).ListAsync(CancellationToken.None);

        // Exit ends at Auto, which ends at tokyo. Local ends at leaving directly, which is not an exit. The
        // group the engine always has is left out: its selection is used only in global mode.
        Assert.Equal(["tokyo"], listed!.Value.InUse);
        Assert.Equal(["seattle"], listed.Value.Others);
    }

    [Theory]
    [InlineData("""{"proxies":{"A":{"type":"Selector","now":"B","all":["B"]},"B":{"type":"Selector","now":"A","all":["A"]}}}""")]
    [InlineData("""{"proxies":{"A":{"type":"Selector","now":"gone","all":["gone"]}}}""")]
    [InlineData("""{"proxies":{"A":{"type":"Selector","now":null,"all":[]}}}""")]
    [InlineData("""{"proxies":{}}""")]
    public async Task A_selection_that_goes_round_in_a_circle_or_names_nothing_ends_at_nothing(string listing)
    {
        var listed = await Exits(Controller((_, _) => HttpStatusCode.OK, listing)).ListAsync(CancellationToken.None);

        Assert.Empty(listed!.Value.InUse);
        Assert.Empty(listed.Value.Others);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, Listing)]
    [InlineData(HttpStatusCode.OK, "{}")]
    [InlineData(HttpStatusCode.OK, "not json")]
    public async Task An_engine_that_cannot_list_its_proxies_cannot_be_asked_about_its_exits(HttpStatusCode status, string listing)
    {
        var controller = Controller((_, _) => HttpStatusCode.OK, listing, status);

        Assert.Null(await Exits(controller).ListAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.CouldNotAsk, await new ExitSelectedProbe(Exits(controller)).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.CouldNotAsk, await new ExitAnyProbe(Exits(controller)).AskAsync(CancellationToken.None));
    }

    // ---- the pages -----------------------------------------------------------------------------------------------

    // A working exit costs one request. A probe is down only when none of its pages answers, so one site's
    // outage changes nothing.
    [Fact]
    public async Task A_working_exit_is_asked_for_one_page_and_a_failing_page_brings_in_the_others()
    {
        var healthy = Controller((_, _) => HttpStatusCode.OK);
        var oneSiteDown = Controller((_, page) => page == Pages[0] ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);
        var dead = Controller((_, _) => HttpStatusCode.GatewayTimeout);

        Assert.True(await Exits(healthy).AnswersAsync("tokyo", CancellationToken.None));
        Assert.True(await Exits(oneSiteDown).AnswersAsync("tokyo", CancellationToken.None));
        Assert.False(await Exits(dead).AnswersAsync("tokyo", CancellationToken.None));

        Assert.Single(healthy.Requests);
        Assert.Equal(3, oneSiteDown.Requests.Count);
        Assert.Equal(3, dead.Requests.Count);
    }

    [Fact]
    public async Task The_pages_are_the_ones_that_are_named_and_the_agreed_ones_when_none_are()
    {
        var named = new MonitorOptions();
        named.Pages.Add("https://one.example.test/204");
        var controller = Controller((_, _) => HttpStatusCode.ServiceUnavailable);

        Assert.False(await Exits(controller, named).AnswersAsync("tokyo", CancellationToken.None));

        Assert.Equal("http://127.0.0.1:9090/proxies/tokyo/delay?url=https%3A%2F%2Fone.example.test%2F204&timeout=5000", Assert.Single(controller.Requests).Target);
        Assert.Equal(3, MonitorOptions.AgreedPages.Count);
        Assert.All(MonitorOptions.AgreedPages, page => Assert.StartsWith("https://", page, StringComparison.Ordinal));
    }

    // ---- the probes ----------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(false, true, false)]
    public async Task The_exits_in_use_work_when_every_one_of_them_answers(bool tokyoWorks, bool seattleWorks, bool expected)
    {
        var controller = Controller((proxy, _) => (proxy == "tokyo" ? tokyoWorks : seattleWorks) ? HttpStatusCode.OK : HttpStatusCode.ServiceUnavailable);

        var reply = await new ExitSelectedProbe(Exits(controller)).AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.From(expected), reply);
        Assert.Equal(["tokyo"], Tested(controller).Distinct());
    }

    [Fact]
    public async Task With_nothing_but_leaving_directly_in_use_there_is_no_exit_to_ask_about()
    {
        var controller = Controller((_, _) => HttpStatusCode.OK, """{"proxies":{"Local":{"type":"Selector","now":"DIRECT","all":["DIRECT","REJECT"]},"DIRECT":{"type":"Direct"},"REJECT":{"type":"Reject"}}}""");

        Assert.Equal(ProbeReply.DoesNotApply, await new ExitSelectedProbe(Exits(controller)).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.DoesNotApply, await new ExitAnyProbe(Exits(controller)).AskAsync(CancellationToken.None));
        Assert.Empty(Tested(controller));
    }

    // The engine lists its own placeholders among the proxies, and a group may name any of them. None leaves
    // through another machine, so none is asked a page, whichever group ends at it.
    [Theory]
    [InlineData("Direct")]
    [InlineData("Reject")]
    [InlineData("RejectDrop")]
    [InlineData("Pass")]
    [InlineData("PassRule")]
    [InlineData("Rematch")]
    [InlineData("Compatible")]
    [InlineData("Dns")]
    public async Task What_the_engine_keeps_for_itself_is_never_taken_for_an_exit(string kind)
    {
        var listing = "{\"proxies\":{\"Local\":{\"type\":\"Selector\",\"now\":\"ITS-OWN\",\"all\":[\"ITS-OWN\"]},\"ITS-OWN\":{\"type\":\"" + kind + "\"}}}";
        var controller = Controller((_, _) => HttpStatusCode.OK, listing);

        Assert.Equal(ProbeReply.DoesNotApply, await new ExitSelectedProbe(Exits(controller)).AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.DoesNotApply, await new ExitAnyProbe(Exits(controller)).AskAsync(CancellationToken.None));
        Assert.Empty(Tested(controller));
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(false, false, false)]
    public async Task Any_exit_works_when_one_of_them_answers_whether_it_is_in_use_or_not(bool tokyoWorks, bool seattleWorks, bool expected)
    {
        var controller = Controller((proxy, _) => (proxy == "tokyo" ? tokyoWorks : seattleWorks) ? HttpStatusCode.OK : HttpStatusCode.ServiceUnavailable);

        var reply = await new ExitAnyProbe(Exits(controller)).AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.From(expected), reply);
        Assert.Equal(["seattle", "tokyo"], Tested(controller).Distinct().Order());
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, true)]
    [InlineData(HttpStatusCode.ServiceUnavailable, false)]
    public async Task The_direct_path_is_asked_of_the_engines_own_direct_connection(HttpStatusCode status, bool expected)
    {
        var controller = Controller((_, _) => status);

        var reply = await new DirectEngineProbe(Exits(controller)).AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.From(expected), reply);
        Assert.Equal(["DIRECT"], Tested(controller).Distinct());
    }

    [Fact]
    public async Task An_engine_that_cannot_be_asked_says_nothing_about_the_direct_path()
    {
        var exits = Exits(StubHandler.Throws(new HttpRequestException("refused")));

        Assert.Equal(ProbeReply.CouldNotAsk, await new DirectEngineProbe(exits).AskAsync(CancellationToken.None));
    }

    [Fact]
    public async Task No_more_exits_are_tested_in_one_round_than_the_most_that_is_allowed()
    {
        var names = Enumerable.Range(1, 30).Select(index => $"exit-{index}").ToList();
        var members = string.Join(",", names.Select(name => $"\"{name}\""));
        var proxies = string.Join(",", names.Select(name => $"\"{name}\":{{\"type\":\"Trojan\"}}"));
        var listing = $"{{\"proxies\":{{\"Exit\":{{\"type\":\"Selector\",\"now\":\"exit-1\",\"all\":[{members}]}},{proxies}}}}}";
        var controller = Controller((_, _) => HttpStatusCode.ServiceUnavailable, listing);

        await new ExitAnyProbe(Exits(controller)).AskAsync(CancellationToken.None);

        Assert.Equal(MonitorOptions.MostExitsInOneRound, Tested(controller).Distinct().Count());
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, true)]
    [InlineData(HttpStatusCode.InternalServerError, false)]
    public async Task The_controller_answers_when_it_gives_its_version(HttpStatusCode status, bool expected)
    {
        var controller = StubHandler.Json(status, """{"version":"v1.19.31"}""");

        var reply = await new EngineControllerProbe(controller.CreateClient(), TimeProvider.System).AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.From(expected), reply);
        Assert.Equal("http://127.0.0.1:9090/version", Assert.Single(controller.Requests).Target);
        Assert.Equal(TimeSpan.FromSeconds(1), EngineControllerProbe.Deadline);
    }

    [Fact]
    public async Task A_controller_that_cannot_be_reached_does_not_answer()
    {
        var reply = await new EngineControllerProbe(StubHandler.Throws(new HttpRequestException("refused")).CreateClient(), TimeProvider.System).AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.No, reply);
    }

    // ---- what the engine says of itself --------------------------------------------------------------------------

    [Fact]
    public async Task What_the_engine_says_of_itself_is_read_from_its_settings_and_kept_for_three_seconds()
    {
        var controller = StubHandler.Json(HttpStatusCode.OK, """{"mixed-port":7890,"tun":{"enable":true,"device":"utun8","stack":"gVisor"}}""");
        var time = new FakeTimeProvider();
        var facts = new MihomoEngineFacts(controller.CreateClient(), time);

        var first = await facts.ReadAsync(CancellationToken.None);
        time.Advance(TimeSpan.FromSeconds(2.9));
        var kept = await facts.ReadAsync(CancellationToken.None);

        Assert.Equal(new EngineFacts(7890, TunnelEnabled: true, "utun8"), first);
        Assert.Same(first, kept);
        Assert.Single(controller.Requests);

        time.Advance(TimeSpan.FromSeconds(0.2));
        await facts.ReadAsync(CancellationToken.None);
        Assert.Equal(2, controller.Requests.Count);
        Assert.All(controller.Requests, request => Assert.Equal("http://127.0.0.1:9090/configs", request.Target));
    }

    [Fact]
    public async Task An_engine_that_cannot_be_asked_has_no_facts_and_that_too_is_kept_only_briefly()
    {
        var time = new FakeTimeProvider();
        var answers = new Queue<HttpStatusCode>([HttpStatusCode.InternalServerError, HttpStatusCode.OK]);
        var controller = new StubHandler(_ => new HttpResponseMessage(answers.Dequeue()) { Content = new StringContent("""{"mixed-port":7890}""", Encoding.UTF8, "application/json") });
        var facts = new MihomoEngineFacts(controller.CreateClient(), time);

        Assert.Null(await facts.ReadAsync(CancellationToken.None));
        time.Advance(MihomoEngineFacts.KeptFor);
        Assert.Equal(new EngineFacts(7890, TunnelEnabled: false, null), await facts.ReadAsync(CancellationToken.None));
    }

    // ---- registration --------------------------------------------------------------------------------------------

    [Fact]
    public void The_adapter_brings_one_probe_for_each_question_only_the_engine_can_answer()
    {
        using var provider = new ServiceCollection()
            .AddSingleton<IConfiguration>(new ConfigurationBuilder().Build())
            .AddLogging()
            .AddMihomoEngine()
            .BuildServiceProvider();

        var kinds = provider.GetServices<INetworkProbe>().Select(probe => probe.Kind).Order().ToList();

        Assert.Equal([ProbeKind.DirectEngine, ProbeKind.EngineController, ProbeKind.ExitSelected, ProbeKind.ExitAny], kinds);
        Assert.NotNull(provider.GetService<IEngineFacts>());
    }
}
