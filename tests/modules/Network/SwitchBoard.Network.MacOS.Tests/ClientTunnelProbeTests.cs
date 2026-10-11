using System.Diagnostics;
using System.Net;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// The request a program would send, with no proxy at all. Every page here is a stand-in on loopback. The
/// tunnel is only what the engine is said to say: where the system routes a request is not the probe's doing.
/// </summary>
public sealed class ClientTunnelProbeTests
{
    // The tunnel holds the traffic in these tests unless one says otherwise. Nothing is asked of this machine's
    // routing: a test says what the answer is.
    private static ClientTunnelProbe Probe(StubEngineFacts engine, params string[] pages) => new(engine, Watching.Pages(pages), _ => true);

    [Fact]
    public async Task A_page_that_answers_is_a_yes_and_it_was_asked_for_directly()
    {
        await using var page = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        Assert.Equal(ProbeKind.ClientTunnel, probe.Kind);
        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        // Sent to a proxy, the request line would name the whole address. Sent to the page itself, it names the path.
        Assert.Equal(["GET /generate_204 HTTP/1.1"], page.RequestLines);
    }

    [Fact]
    public async Task When_no_page_answers_it_is_a_no_and_every_page_was_asked()
    {
        await using var failing = StandInServer.Answering(500);
        await using var notHttp = StandInServer.Saying("SSH-2.0-OpenSSH_9.9\r\n\r\n");
        await using var hangingUp = StandInServer.HangingUp();
        var nothingListens = $"http://127.0.0.1:{StandInServer.UnusedPort()}/generate_204";
        using var probe = Probe(StubEngineFacts.TunnelOn, nothingListens, failing.Url(), "not an address", "ftp://127.0.0.1/generate_204", notHttp.Url(), hangingUp.Url());

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        // The stack tries a page that hangs up without a word a few times over by itself, so that one was
        // asked at least once.
        Assert.Single(failing.Requests);
        Assert.Single(notHttp.Requests);
        Assert.NotEmpty(hangingUp.Requests);
    }

    [Fact]
    public async Task An_engine_that_could_not_be_asked_leaves_the_question_unasked()
    {
        await using var page = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.Silent, page.Url());

        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    // SECURITY INVARIANT: the request is sent only while this Mac routes public traffic into the engine's tunnel.
    // With the tunnel gone it would leave from the machine's real address, and a page that came back that way
    // would be taken for the engine's doing.
    [Fact]
    public async Task While_the_tunnel_does_not_hold_the_traffic_nothing_is_sent_and_the_question_is_left_unasked()
    {
        await using var page = StandInServer.Answering(204);
        var asked = new List<string>();
        using var gone = new ClientTunnelProbe(StubEngineFacts.TunnelOn, Watching.Pages(page.Url()), device =>
        {
            asked.Add(device);
            return false;
        });
        using var unnamed = new ClientTunnelProbe(StubEngineFacts.TunnelUnnamed, Watching.Pages(page.Url()), _ => true);

        Assert.Equal(ProbeReply.CouldNotAsk, await gone.AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.CouldNotAsk, await unnamed.AskAsync(CancellationToken.None));

        Assert.Equal([StubEngineFacts.Tunnel], asked);
        Assert.Equal(0, page.Connections);
    }

    // It is looked at again every time, because a tunnel can go between one ask and the next.
    [Fact]
    public async Task Whether_the_tunnel_holds_the_traffic_is_looked_at_before_every_ask()
    {
        await using var page = StandInServer.Answering(204);
        var holds = true;
        using var probe = new ClientTunnelProbe(StubEngineFacts.TunnelOn, Watching.Pages(page.Url()), _ => holds);

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));
        holds = false;
        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));

        Assert.Single(page.Requests);
    }

    // Without the tunnel a request of this machine's does not pass through the engine. That it comes back would
    // say nothing of the engine, so it is not sent.
    [Fact]
    public async Task With_the_tunnel_off_the_question_does_not_apply_and_nothing_is_sent()
    {
        await using var page = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.NothingOn, page.Url());

        Assert.Equal(ProbeReply.DoesNotApply, await probe.AskAsync(CancellationToken.None));

        Assert.Equal(0, page.Connections);
    }

    [Theory]
    [InlineData(200, true)]
    [InlineData(204, true)]
    [InlineData(206, true)]
    [InlineData(301, false)]
    [InlineData(302, false)]
    [InlineData(401, false)]
    [InlineData(404, false)]
    [InlineData(500, false)]
    [InlineData(503, false)]
    public async Task Only_a_2xx_status_is_an_answer(int status, bool answers)
    {
        await using var page = StandInServer.Answering(status);
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        Assert.Equal(ProbeReply.From(answers), await probe.AskAsync(CancellationToken.None));
    }

    // A way that works costs one request.
    [Fact]
    public async Task When_the_first_page_answers_no_other_page_is_asked()
    {
        await using var answering = StandInServer.Answering(204);
        await using var spare = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.TunnelOn, answering.Url(), spare.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Single(answering.Requests);
        Assert.Empty(spare.Requests);
    }

    // One site's outage changes nothing: the others are asked, together, and one of them answering is enough.
    [Fact]
    public async Task When_the_first_page_fails_the_others_are_asked_and_one_that_answers_is_enough()
    {
        await using var failing = StandInServer.Answering(503);
        await using var answering = StandInServer.Answering(204);
        var nothingListens = $"http://127.0.0.1:{StandInServer.UnusedPort()}/generate_204";
        using var probe = Probe(StubEngineFacts.TunnelOn, nothingListens, failing.Url(), answering.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Single(failing.Requests);
        Assert.Single(answering.Requests);
    }

    // However many pages there are, a way that does not work is known after two deadlines: the first page's,
    // and one for all the others together.
    [Fact]
    public async Task The_others_are_asked_together_so_that_a_dead_way_is_known_after_two_deadlines()
    {
        await using var first = StandInServer.Silent();
        await using var second = StandInServer.Silent();
        await using var third = StandInServer.Silent();
        await using var fourth = StandInServer.Silent();
        using var probe = Probe(StubEngineFacts.TunnelOn, first.Url(), second.Url(), third.Url(), fourth.Url());
        var asked = Stopwatch.StartNew();

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        Assert.InRange(asked.Elapsed, Watching.Deadline * 1.8, Watching.Deadline * 3.5);
        Assert.All(new[] { first, second, third, fourth }, page => Assert.Equal(1, page.Connections));
    }

    [Fact]
    public async Task A_page_that_does_not_answer_within_the_deadline_is_a_no()
    {
        await using var page = StandInServer.Silent();
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());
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
        using var probe = Probe(StubEngineFacts.TunnelOn, silent.Url(), answering.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));
    }

    // A deadline that passes is the probe's own answer. A caller that gives up is not told no: it asked for
    // nothing more, and a no it never waited for would be counted as evidence.
    [Fact]
    public async Task A_caller_that_cancels_is_cancelled_and_not_told_no()
    {
        await using var page = StandInServer.Silent();
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());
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
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));

        Assert.Single(page.Requests);
        Assert.Equal(0, landing.Connections);
    }

    // A connection kept from an earlier request can go on working after the way it was made over has stopped,
    // and would answer for it.
    [Fact]
    public async Task Two_asks_in_a_row_use_two_connections_and_carry_nothing_from_one_to_the_next()
    {
        await using var page = StandInServer.Answering(204, "Set-Cookie: seen=before");
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        await probe.AskAsync(CancellationToken.None);
        await probe.AskAsync(CancellationToken.None);

        Assert.Equal(2, page.Connections);
        Assert.Equal(2, page.Requests.Count);
        Assert.All(page.Requests, request => Assert.DoesNotContain("Cookie:", request, StringComparison.OrdinalIgnoreCase));

        // The page itself would have let one connection carry both, and its cookie come back: a client that
        // keeps what it is given uses one more connection for two requests, and sends the cookie on the second.
        using var keeping = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        using var first = await keeping.GetAsync(page.Url());
        using var second = await keeping.GetAsync(page.Url());
        Assert.Equal(3, page.Connections);
        Assert.Contains("Cookie: seen=before", page.Requests[^1], StringComparison.Ordinal);
    }

    // What a page learns from the request is where it was sent, and nothing else: no name for the program that
    // sent it. Inside a trace, the stack would add the trace's identifiers to it, and they are this process's
    // and no page's to have.
    [Fact]
    public async Task The_request_is_a_plain_get_that_says_nothing_of_who_sent_it()
    {
        await using var page = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());
        using var trace = new Activity("what the monitor is doing").Start();

        await probe.AskAsync(CancellationToken.None);

        string[] head = [.. page.Requests[0].Split("\r\n", StringSplitOptions.RemoveEmptyEntries)];
        Assert.Equal("GET /generate_204 HTTP/1.1", head[0]);
        Assert.Equal([$"Host: 127.0.0.1:{page.Port}"], head[1..]);

        // A client that is told nothing does add them, so the trace is in force for the request above.
        using var ordinary = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        using var response = await ordinary.GetAsync(page.Url());
        Assert.Contains("traceparent:", page.Requests[^1], StringComparison.OrdinalIgnoreCase);
    }

    // Only the status line matters. A page that promises a long body and never sends it has answered all the
    // same, well within the deadline that waiting for the body would run into.
    [Fact]
    public async Task The_body_is_not_waited_for()
    {
        await using var page = StandInServer.Answering(200, "Content-Length: 1000000");
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());

        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));
    }

    // UseProxy is off so that a proxy set for the whole machine, or in the environment, is never the way this
    // request takes: it would answer for itself, and the tunnel would not have been asked.
    [Fact]
    public async Task A_proxy_that_is_set_for_every_program_is_not_used()
    {
        await using var page = StandInServer.Answering(204);
        await using var proxy = StandInServer.Answering(204);
        using var probe = Probe(StubEngineFacts.TunnelOn, page.Url());
        var before = HttpClient.DefaultProxy;
        HttpClient.DefaultProxy = new WebProxy(proxy.Url("/"));
        try
        {
            // A client that is told nothing goes through it, so it is in force for what follows.
            using var ordinary = new HttpClient();
            using var response = await ordinary.GetAsync(page.Url());
            Assert.Equal([$"GET {page.Url()} HTTP/1.1"], proxy.RequestLines);
            Assert.Equal(0, page.Connections);

            Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

            Assert.Single(proxy.Requests);
            Assert.Equal(["GET /generate_204 HTTP/1.1"], page.RequestLines);
        }
        finally
        {
            HttpClient.DefaultProxy = before;
        }
    }
}
