using System.Diagnostics;
using System.Net;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// The request a program sends when it is told to use the engine's proxy port. The port is a stand-in proxy on
/// loopback that records what it was sent, and every page is a stand-in on loopback too.
/// </summary>
public sealed class ClientProxyProbeTests
{
    private static ClientProxyProbe Probe(StandInServer proxy, params string[] pages) => Probe(StubEngineFacts.ProxyOn(proxy.Port), pages);

    private static ClientProxyProbe Probe(StubEngineFacts engine, params string[] pages) => new(engine, Watching.Pages(pages));

    [Fact]
    public async Task A_page_that_comes_back_through_the_proxy_port_is_a_yes()
    {
        await using var page = StandInServer.Answering(204);
        await using var proxy = StandInServer.PassingOn();
        var probe = Probe(proxy, page.Url());

        Assert.Equal(ProbeKind.ClientProxy, probe.Kind);
        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        // The proxy was asked for the page by its whole address, which is how a proxy is asked, and passed it on.
        Assert.Equal([$"GET {page.Url()} HTTP/1.1"], proxy.RequestLines);
        Assert.Equal(["GET /generate_204 HTTP/1.1"], page.RequestLines);
    }

    // The proxy answers for the page here and passes nothing on. Had the probe gone to the page by any other
    // way, the page would have seen a connection.
    [Fact]
    public async Task Nothing_reaches_a_page_except_through_the_proxy()
    {
        await using var page = StandInServer.Answering(500);
        await using var proxy = StandInServer.Answering(204);
        var probe = Probe(proxy, page.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    // SECURITY INVARIANT: the probe never sends through anything but this machine's own engine port. The proxy's
    // address is loopback whatever the port; the engine supplies a number and nothing else.
    [Theory]
    [InlineData(1)]
    [InlineData(1080)]
    [InlineData(65535)]
    public void The_proxy_is_on_this_machine_whatever_port_the_engine_names(int port)
    {
        var proxy = ClientProxyProbe.EngineProxy(port);

        Assert.Equal(new Uri($"http://127.0.0.1:{port}/"), proxy);
        Assert.True(proxy.IsLoopback);
        Assert.Empty(proxy.UserInfo);
    }

    [Fact]
    public async Task When_no_page_comes_back_it_is_a_no_and_every_page_was_asked_the_first_one_first()
    {
        await using var proxy = StandInServer.Answering(502);
        string[] pages = ["http://127.0.0.1:1/first", "not an address", "http://127.0.0.1:1/second", "http://127.0.0.1:1/third"];
        var probe = Probe(proxy, pages);

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        // The first page alone, and then the others together, in whatever order they arrive.
        Assert.Equal("GET http://127.0.0.1:1/first HTTP/1.1", proxy.RequestLines[0]);
        Assert.Equal(["GET http://127.0.0.1:1/second HTTP/1.1", "GET http://127.0.0.1:1/third HTTP/1.1"], proxy.RequestLines.Skip(1).Order(StringComparer.Ordinal));
    }

    // The engine says it has a port and nothing is there. The request did not come back through it.
    [Fact]
    public async Task A_port_that_nothing_listens_on_is_a_no()
    {
        await using var page = StandInServer.Answering(204);
        var probe = Probe(StubEngineFacts.ProxyOn(StandInServer.UnusedPort()), page.Url());

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    [Fact]
    public async Task An_engine_that_could_not_be_asked_leaves_the_question_unasked()
    {
        await using var page = StandInServer.Answering(204);
        var probe = Probe(StubEngineFacts.Silent, page.Url());

        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    [Fact]
    public async Task An_engine_with_no_proxy_port_is_not_asked_about_one()
    {
        await using var page = StandInServer.Answering(204);
        var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        Assert.Equal(ProbeReply.DoesNotApply, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    // The engine is asked for a port and may say anything. A number that is not one says nothing of where to
    // ask, and is neither an error of the probe's nor a reason to say the proxy is down.
    [Theory]
    [InlineData(-1)]
    [InlineData(65536)]
    [InlineData(int.MaxValue)]
    public async Task A_number_that_is_not_a_port_leaves_the_question_unasked(int port)
    {
        await using var page = StandInServer.Answering(204);
        var probe = Probe(StubEngineFacts.ProxyOn(port), page.Url());

        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    [Theory]
    [InlineData(200, true)]
    [InlineData(204, true)]
    [InlineData(206, true)]
    [InlineData(301, false)]
    [InlineData(302, false)]
    [InlineData(404, false)]
    [InlineData(407, false)]
    [InlineData(500, false)]
    [InlineData(502, false)]
    public async Task Only_a_2xx_status_is_an_answer(int status, bool answers)
    {
        await using var proxy = StandInServer.Answering(status);
        var probe = Probe(proxy, "http://127.0.0.1:1/generate_204");

        Assert.Equal(ProbeReply.From(answers), await probe.AskAsync(CancellationToken.None));
    }

    // A way that works costs one request.
    [Fact]
    public async Task When_the_first_page_answers_no_other_page_is_asked()
    {
        await using var answering = StandInServer.Answering(204);
        await using var spare = StandInServer.Answering(204);
        await using var proxy = StandInServer.PassingOn();
        var probe = Probe(proxy, answering.Url(), spare.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Equal([$"GET {answering.Url()} HTTP/1.1"], proxy.RequestLines);
        Assert.Empty(spare.Requests);
    }

    // One site's outage changes nothing: the others are asked, together, and one of them answering is enough.
    [Fact]
    public async Task When_the_first_page_fails_the_others_are_asked_and_one_that_answers_is_enough()
    {
        await using var failing = StandInServer.Answering(503);
        await using var answering = StandInServer.Answering(204);
        await using var proxy = StandInServer.PassingOn();
        var nothingListens = $"http://127.0.0.1:{StandInServer.UnusedPort()}/generate_204";
        var probe = Probe(proxy, nothingListens, failing.Url(), answering.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Equal($"GET {nothingListens} HTTP/1.1", proxy.RequestLines[0]);
        Assert.Equal(new[] { $"GET {failing.Url()} HTTP/1.1", $"GET {answering.Url()} HTTP/1.1" }.Order(StringComparer.Ordinal), proxy.RequestLines.Skip(1).Order(StringComparer.Ordinal));
        Assert.Single(answering.Requests);
    }

    // The agreed pages are asked for over TLS, and a proxy is asked for those differently: for a way through to
    // the page's host, by name. It goes to the proxy all the same, and a proxy that refuses has not answered.
    [Fact]
    public async Task A_page_over_tls_is_asked_of_the_proxy_too()
    {
        await using var proxy = StandInServer.Answering(502);
        var probe = Probe(proxy, "https://127.0.0.1:1/generate_204");

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(["CONNECT 127.0.0.1:1 HTTP/1.1"], proxy.RequestLines);
    }

    [Fact]
    public async Task A_page_that_does_not_come_back_within_the_deadline_is_a_no()
    {
        await using var page = StandInServer.Silent();
        await using var proxy = StandInServer.PassingOn();
        var probe = Probe(proxy, page.Url());
        var asked = Stopwatch.StartNew();

        var reply = await probe.AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.No, reply);
        Assert.InRange(asked.Elapsed, Watching.Deadline * 0.9, Watching.Deadline * 10);
    }

    // The deadline is one request's. A page that used all of its own leaves the next page all of its own.
    [Fact]
    public async Task A_page_that_ran_out_of_time_takes_none_of_the_next_pages()
    {
        await using var silent = StandInServer.Silent();
        await using var answering = StandInServer.Answering(204);
        await using var proxy = StandInServer.PassingOn();
        var probe = Probe(proxy, silent.Url(), answering.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));
    }

    // A deadline that passes is the probe's own answer. A caller that gives up is not told no: it asked for
    // nothing more, and a no it never waited for would be counted as evidence.
    [Fact]
    public async Task A_caller_that_cancels_is_cancelled_and_not_told_no()
    {
        await using var proxy = StandInServer.Silent();
        var probe = Probe(proxy, "http://127.0.0.1:1/generate_204");
        using var whileWaiting = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        using var beforehand = new CancellationTokenSource();
        await beforehand.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(whileWaiting.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(beforehand.Token));
    }

    // A captive portal answers every request with a redirect to its own page, which then answers 200.
    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    public async Task A_redirect_is_not_followed_and_is_not_an_answer(int status)
    {
        await using var landing = StandInServer.Answering(200);
        await using var page = StandInServer.Answering(status, $"Location: {landing.Url("/landed")}");
        await using var proxy = StandInServer.PassingOn();
        var probe = Probe(proxy, page.Url());

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        Assert.Equal([$"GET {page.Url()} HTTP/1.1"], proxy.RequestLines);
        Assert.Equal(0, landing.Connections);
    }

    // A connection kept from an earlier request can go on working after the way it was made over has stopped,
    // and would answer for it. Through a proxy that is the connection to the proxy, whatever the page.
    [Fact]
    public async Task Two_asks_in_a_row_use_two_connections_and_carry_nothing_from_one_to_the_next()
    {
        await using var proxy = StandInServer.Answering(204, "Set-Cookie: seen=before");
        string[] pages = ["http://127.0.0.1:1/generate_204"];
        var probe = Probe(proxy, pages);

        await probe.AskAsync(CancellationToken.None);
        await probe.AskAsync(CancellationToken.None);

        Assert.Equal(2, proxy.Connections);
        Assert.Equal(2, proxy.Requests.Count);
        Assert.All(proxy.Requests, request => Assert.DoesNotContain("Cookie:", request, StringComparison.OrdinalIgnoreCase));

        // The proxy itself would have let one connection carry both, and its cookie come back: a client that
        // keeps what it is given uses one more connection for two requests, and sends the cookie on the second.
        using var keeping = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy(proxy.Url("/")) });
        using var first = await keeping.GetAsync(pages[0]);
        using var second = await keeping.GetAsync(pages[0]);
        Assert.Equal(3, proxy.Connections);
        Assert.Contains("Cookie: seen=before", proxy.Requests[^1], StringComparison.Ordinal);
    }

    // Within one ask as well: every page is asked for through the same proxy, and over a connection of its own.
    [Fact]
    public async Task Each_page_of_one_ask_has_a_connection_of_its_own()
    {
        await using var proxy = StandInServer.Answering(502);
        var probe = Probe(proxy, "http://127.0.0.1:1/first", "http://127.0.0.1:1/second", "http://127.0.0.1:1/third");

        await probe.AskAsync(CancellationToken.None);

        Assert.Equal(3, proxy.Requests.Count);
        Assert.Equal(3, proxy.Connections);
    }

    // What a proxy and a page learn from the request is where it was sent, and nothing else: no name for the
    // program that sent it. Inside a trace, the stack would add the trace's identifiers to it, and they are
    // this process's and no page's to have.
    [Fact]
    public async Task The_request_is_a_plain_get_that_says_nothing_of_who_sent_it()
    {
        await using var proxy = StandInServer.Answering(204);
        var page = "http://127.0.0.1:1/generate_204";
        var probe = Probe(proxy, page);
        using var trace = new Activity("what the monitor is doing").Start();

        await probe.AskAsync(CancellationToken.None);

        string[] head = [.. proxy.Requests[0].Split("\r\n", StringSplitOptions.RemoveEmptyEntries)];
        Assert.Equal($"GET {page} HTTP/1.1", head[0]);
        Assert.Equal(["Host: 127.0.0.1:1"], head[1..]);

        // A client that is told nothing does add them, so the trace is in force for the request above.
        using var ordinary = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy(proxy.Url("/")) });
        using var response = await ordinary.GetAsync(page);
        Assert.Contains("traceparent:", proxy.Requests[^1], StringComparison.OrdinalIgnoreCase);
    }
}
