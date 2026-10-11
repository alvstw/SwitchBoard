using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The engine's web UI, switched on and off at runtime through SwitchBoard. A real gateway listener is
/// opened on a loopback port and relays to a stand-in controller on a real Unix socket.
/// </summary>
public sealed class EngineUiGatewayTests : IAsyncLifetime
{
    private const AccessPermissions All = AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;

    private readonly int _port = FreePort();
    private FakeController _engine = null!;
    private DaemonFactory _factory = null!;
    private HttpClient _api = null!;
    private HttpClient _browser = null!;

    public async Task InitializeAsync()
    {
        _engine = await FakeController.StartAsync();
        _factory = new DaemonFactory
        {
            Settings =
            {
                ["EngineUi:Enabled"] = "true",
                ["EngineUi:Port"] = _port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["Mihomo:Controller"] = "unix:" + _engine.SocketPath,
            },
        };

        _api = await _factory.CreateClientAsync(All);

        // A browser on this machine: a real connection to the gateway's port, no proxy, no credentials.
        _browser = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{_port}") };
    }

    public async Task DisposeAsync()
    {
        _browser.Dispose();
        _api.Dispose();
        await _factory.DisposeAsync();
        await _engine.DisposeAsync();
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private async Task<EngineUiGrantDto> OpenAsync(int? lifetimeMinutes = null)
    {
        var response = await _api.PostAsync("/v1/network/engine/ui/open", Json.Body(new { lifetimeMinutes }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.ReadAsync<EngineUiGrantDto>();
    }

    private HttpRequestMessage Engine(HttpMethod method, string path, string? secret) => new(method, path)
    {
        Headers = { Authorization = secret is null ? null : new AuthenticationHeaderValue("Bearer", secret) },
    };

    private async Task AssertNothingListensAsync()
    {
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => _browser.GetAsync("/ui/index.html"));
        Assert.IsAssignableFrom<SocketException>(failure.InnerException);
    }

    [Fact]
    public async Task Until_it_is_opened_the_engine_ui_is_closed_and_nothing_listens()
    {
        var status = await (await _api.GetAsync("/v1/network/engine/ui")).ReadAsync<EngineUiDto>();

        Assert.Equal(new EngineUiDto(EngineUiState.Closed, null, null, null), status);
        await AssertNothingListensAsync();
        Assert.Empty(_engine.Requests);
    }

    [Theory]
    [InlineData(AccessPermissions.Observe)]
    [InlineData(AccessPermissions.Control)]
    [InlineData(AccessPermissions.Observe | AccessPermissions.Control)]
    public async Task Opening_and_closing_take_the_highest_permission(AccessPermissions permissions)
    {
        using var client = await _factory.CreateClientAsync(permissions);

        var open = await client.PostAsync("/v1/network/engine/ui/open", Json.Body(new { }));
        var close = await client.PostAsync("/v1/network/engine/ui/close", null);

        Assert.Equal(HttpStatusCode.Forbidden, open.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, close.StatusCode);
        await AssertNothingListensAsync();
    }

    // SECURITY INVARIANT: what a request's body says is taken from the body alone. A lifetime in the address is
    // not the lifetime: here it would be the longest there is, and it is the one in the body.
    [Fact]
    public async Task A_lifetime_in_the_address_is_not_the_lifetime()
    {
        var response = await _api.PostAsync($"/v1/network/engine/ui/open?lifetimeMinutes={EngineUiConsts.MaxLifetimeMinutes}", Json.Body(new { lifetimeMinutes = 1 }));

        var grant = await response.ReadAsync<EngineUiGrantDto>();
        Assert.Equal(_factory.Time.GetUtcNow().AddMinutes(1), grant.EngineUi.ExpiresAt);
    }

    [Fact]
    public async Task Opening_starts_a_loopback_listener_and_answers_once_with_a_fresh_secret()
    {
        var response = await _api.PostAsync("/v1/network/engine/ui/open", Json.Body(new { }));
        var grant = await response.ReadAsync<EngineUiGrantDto>();

        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(EngineUiState.Open, grant.EngineUi.State);
        Assert.Equal($"http://127.0.0.1:{_port}", grant.EngineUi.Address);
        Assert.Equal($"http://127.0.0.1:{_port}/ui/", grant.EngineUi.Url);
        Assert.Equal(_factory.Time.GetUtcNow().AddMinutes(EngineUiConsts.DefaultLifetimeMinutes), grant.EngineUi.ExpiresAt);
        Assert.True(grant.Secret.Length >= 43);

        var status = await (await _api.GetAsync("/v1/network/engine/ui")).ReadAsync<EngineUiDto>();
        Assert.Equal(grant.EngineUi, status);
        Assert.DoesNotContain(grant.Secret, await (await _api.GetAsync("/v1/network/engine/ui")).Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_engine_uis_files_come_from_the_engine_without_a_secret_and_without_its_cross_origin_headers()
    {
        await OpenAsync();

        var page = await _browser.GetAsync("/ui/index.html");

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("<html>engine ui</html>", await page.Content.ReadAsStringAsync());
        Assert.False(page.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.False(page.Headers.Contains("Server"));
    }

    [Fact]
    public async Task The_controller_is_relayed_only_with_the_secret_which_never_reaches_the_engine()
    {
        var grant = await OpenAsync();

        var withoutSecret = await _browser.SendAsync(Engine(HttpMethod.Get, "/version", secret: null));
        var wrongSecret = await _browser.SendAsync(Engine(HttpMethod.Get, "/version", "not-the-secret"));
        var read = await _browser.SendAsync(Engine(HttpMethod.Get, "/version", grant.Secret));
        var write = await _browser.SendAsync(Engine(HttpMethod.Put, "/proxies/Exit", grant.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, withoutSecret.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongSecret.StatusCode);
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Contains("1.19.31", await read.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NoContent, write.StatusCode);

        Assert.Equal([("GET", "/version"), ("PUT", "/proxies/Exit")], _engine.Requests.Select(request => (request.Method, request.PathAndQuery)));
        Assert.All(_engine.Requests, request => Assert.Null(request.Authorization));
    }

    // SECURITY INVARIANT: the calls that could harm the engine are refused by the gateway and never reach it.
    [Theory]
    [InlineData("POST", "/upgrade")]
    [InlineData("POST", "/restart")]
    [InlineData("PUT", "/configs")]
    [InlineData("PUT", "/storage/settings")]
    [InlineData("PUT", "/providers/proxies/default")]
    [InlineData("GET", "/debug/pprof")]
    [InlineData("GET", "/group/Auto/delay?url=http%3A%2F%2Fexample.invalid&timeout=5000")]
    [InlineData("GET", "/providers/proxies/default/healthcheck")]
    [InlineData("GET", "/dns/query?name=example.invalid")]
    [InlineData("GET", "/storage/settings")]
    [InlineData("GET", "/")]
    [InlineData("PATCH", "/configs")]
    public async Task What_could_harm_the_engine_is_refused_and_never_reaches_it(string method, string path)
    {
        var grant = await OpenAsync();

        using var request = Engine(new HttpMethod(method), path, grant.Secret);
        request.Content = new StringContent("""{"payload":"mixed-port: 1"}""", Encoding.UTF8, "application/json");
        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_engine.Requests);
    }

    // What the engine UI shows comes through, address and query as they were asked.
    [Theory]
    [InlineData("/configs")]
    [InlineData("/proxies")]
    [InlineData("/proxies/Exit")]
    [InlineData("/proxies/Exit/delay?url=http%3A%2F%2Fexample.invalid&timeout=5000")]
    [InlineData("/group")]
    [InlineData("/group/Auto")]
    [InlineData("/providers/proxies")]
    [InlineData("/providers/proxies/default")]
    [InlineData("/providers/rules")]
    [InlineData("/rules")]
    [InlineData("/connections")]
    public async Task A_read_the_list_names_reaches_the_engine_as_it_was_asked(string pathAndQuery)
    {
        var grant = await OpenAsync();

        var response = await _browser.SendAsync(Engine(HttpMethod.Get, pathAndQuery, grant.Secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal([("GET", pathAndQuery)], _engine.Requests.Select(request => (request.Method, request.PathAndQuery)));
    }

    // SECURITY INVARIANT: of the engine's running settings only the routing mode can be changed through the
    // gateway, and the bytes the engine is sent are the bytes that were checked.
    [Theory]
    [InlineData("""{"mode":"global"}""")]
    [InlineData("""{"mode":"Direct"}""")]
    [InlineData("{\n  \"mode\" :\t\"rule\"\n}\r\n")]
    public async Task A_change_of_the_routing_mode_reaches_the_engine_byte_for_byte(string body)
    {
        var grant = await OpenAsync();
        var sent = Encoding.UTF8.GetBytes(body);

        using var request = Engine(HttpMethod.Patch, "/configs", grant.Secret);
        request.Content = new ByteArrayContent(sent) { Headers = { ContentType = new MediaTypeHeaderValue("application/json") } };
        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal([("PATCH", "/configs")], _engine.Requests.Select(seen => (seen.Method, seen.PathAndQuery)));
        var relayed = Assert.Single(_engine.Bodies);
        Assert.Equal(sent, relayed.Body);
        Assert.Equal(sent.Length, relayed.DeclaredLength);
    }

    // SECURITY INVARIANT: the same call of the engine opens listeners to the network and takes the tunnel away.
    // None of that reaches the engine, alone or beside the mode, whatever secret is presented.
    [Theory]
    [InlineData("""{"allow-lan":true}""")]
    [InlineData("""{"bind-address":"*"}""")]
    [InlineData("""{"interface-name":"en0"}""")]
    [InlineData("""{"tun":{"enable":false}}""")]
    [InlineData("""{"mixed-port":7890}""")]
    [InlineData("""{"log-level":"debug"}""")]
    [InlineData("""{"mode":"rule","allow-lan":true}""")]
    [InlineData("""{"allow-lan":true,"mode":"rule"}""")]
    [InlineData("""{"mode":"rule","mode":"direct"}""")]
    [InlineData("""{"Mode":"rule"}""")]
    [InlineData("""{"mode":"script"}""")]
    [InlineData("""["mode","rule"]""")]
    [InlineData("""{"mode":"rule"}{"allow-lan":true}""")]
    [InlineData("mode=rule")]
    public async Task No_other_change_to_the_running_settings_reaches_the_engine(string body)
    {
        var grant = await OpenAsync();

        using var request = Engine(HttpMethod.Patch, "/configs", grant.Secret);
        request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_engine.Requests);
        Assert.Empty(_engine.Bodies);
    }

    [Fact]
    public async Task A_change_to_the_settings_that_is_too_long_states_no_length_or_has_no_body_is_refused_unread()
    {
        var grant = await OpenAsync();
        var mode = """{"mode":"rule"}""";

        using var tooLong = Engine(HttpMethod.Patch, "/configs", grant.Secret);
        tooLong.Content = new StringContent(mode + new string(' ', 200), Encoding.UTF8, "application/json");
        using var empty = Engine(HttpMethod.Patch, "/configs", grant.Secret);
        var (unstated, _) = await RawAsync(
            $"PATCH /configs HTTP/1.1\nHost: 127.0.0.1:{_port}\nAuthorization: Bearer {grant.Secret}\nContent-Type: application/json\nTransfer-Encoding: chunked\nConnection: close\n\nf\n{mode}\n0\n\n");

        Assert.Equal(HttpStatusCode.Forbidden, (await _browser.SendAsync(tooLong)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _browser.SendAsync(empty)).StatusCode);
        Assert.Equal(403, unstated);
        Assert.Empty(_engine.Requests);
    }

    [Fact]
    public async Task A_change_to_the_settings_whose_body_stops_short_never_reaches_the_engine()
    {
        var grant = await OpenAsync();

        // It says fifteen bytes, sends eight, and goes away.
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, _port);
            await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(
                $"PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1:{_port}\r\nAuthorization: Bearer {grant.Secret}\r\nContent-Length: 15\r\n\r\n{{\"mode\":"));
        }

        // The gateway has dealt with it by the time it answers the next request, and the engine saw only that one.
        Assert.Equal(HttpStatusCode.OK, (await _browser.SendAsync(Engine(HttpMethod.Get, "/version", grant.Secret))).StatusCode);
        await Task.Delay(200);
        Assert.Equal([("GET", "/version")], _engine.Requests.Select(seen => (seen.Method, seen.PathAndQuery)));
    }

    // SECURITY INVARIANT: no other page can show the engine UI inside itself, whatever is answered and whatever
    // the engine said about it.
    [Theory]
    [InlineData("/ui/index.html", false, HttpStatusCode.OK)]
    [InlineData("/ui/says-so-itself.html", false, HttpStatusCode.OK)]
    [InlineData("/version", true, HttpStatusCode.OK)]
    [InlineData("/version", false, HttpStatusCode.Unauthorized)]
    [InlineData("/restart", true, HttpStatusCode.Forbidden)]
    public async Task Every_answer_forbids_any_page_to_frame_it(string path, bool withSecret, HttpStatusCode expected)
    {
        var grant = await OpenAsync();

        var response = await _browser.SendAsync(Engine(HttpMethod.Get, path, withSecret ? grant.Secret : null));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(["DENY"], response.Headers.GetValues("X-Frame-Options"));
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy"));
    }

    [Fact]
    public async Task A_policy_the_engine_sent_for_its_page_is_kept_beside_the_one_against_framing()
    {
        await OpenAsync();

        var page = await _browser.GetAsync("/ui/says-so-itself.html");

        Assert.Equal(["default-src 'self'", "frame-ancestors 'none'"], page.Headers.GetValues("Content-Security-Policy"));
    }

    [Fact]
    public async Task A_refusal_for_a_wrong_host_name_forbids_framing_too()
    {
        await OpenAsync();
        using var request = Engine(HttpMethod.Get, "/ui/index.html", secret: null);
        request.Headers.Host = "evil.example";

        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(["DENY"], response.Headers.GetValues("X-Frame-Options"));
    }

    // SECURITY INVARIANT: the listener takes thirty-two connections at once. One more is closed as it arrives,
    // and has its turn when another has gone.
    [Fact]
    public async Task The_listener_takes_no_more_connections_at_once_than_its_bound()
    {
        const int Bound = 32;
        await OpenAsync();
        var held = new List<TcpClient>();
        try
        {
            // Each of these asks for something and keeps its connection, so each is known to hold a place.
            for (var connection = 0; connection < Bound; connection++)
            {
                var client = new TcpClient();
                held.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, _port);
                Assert.Equal(401, await AskAndKeepAsync(client));
            }

            using var oneMore = new TcpClient();
            await oneMore.ConnectAsync(IPAddress.Loopback, _port);
            Assert.Equal(0, await oneMore.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));

            held[0].Dispose();
            for (var attempt = 0; ; attempt++)
            {
                using var later = new TcpClient();
                await later.ConnectAsync(IPAddress.Loopback, _port);
                if (await AskAndKeepAsync(later) == 401)
                {
                    break;
                }

                Assert.True(attempt < 100, "A place that was given back was not given to anyone.");
                await Task.Delay(50);
            }
        }
        finally
        {
            held.ForEach(client => client.Dispose());
        }
    }

    // The bound on connections is a bound on requests in hand only because a connection carries one request
    // at a time. The other protocol, which carries a hundred, is not spoken here.
    [Fact]
    public async Task A_connection_carries_one_request_at_a_time_because_only_http_1_is_spoken()
    {
        await OpenAsync();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/ui/index.html") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };

        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => _browser.SendAsync(request));

        Assert.Contains("HTTP_1_1_REQUIRED", refused.Message, StringComparison.Ordinal);
        Assert.Empty(_engine.Requests);
    }

    // SECURITY INVARIANT: a request's headers are bounded in number and in size before anything reads them.
    [Theory]
    [InlineData(40, 16, 200)]
    [InlineData(60, 16, 431)]
    [InlineData(4, 2_000, 200)]
    [InlineData(4, 5_000, 431)]
    public async Task A_request_with_more_or_larger_headers_than_the_bound_is_refused(int count, int size, int expected)
    {
        await OpenAsync();
        var headers = string.Concat(Enumerable.Range(0, count).Select(header => $"X-Filler-{header}: {new string('v', size)}\n"));

        var (status, _) = await RawAsync($"GET /ui/index.html HTTP/1.1\nHost: 127.0.0.1:{_port}\n{headers}Connection: close\n\n");

        Assert.Equal(expected, status);
    }

    /// <summary>Sends exactly these bytes, as no HTTP client library would, and returns the status and the whole answer.</summary>
    private async Task<(int Status, string Answer)> RawAsync(string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, _port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request.ReplaceLineEndings("\r\n")));

        using var reader = new StreamReader(stream, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(10));
        return (int.Parse(answer.AsSpan(9, 3), System.Globalization.CultureInfo.InvariantCulture), answer);
    }

    /// <summary>
    /// Asks for the engine's version without the secret on a connection that stays open, and returns the status,
    /// or nothing when the connection was closed without an answer.
    /// </summary>
    private async Task<int?> AskAndKeepAsync(TcpClient client)
    {
        var stream = client.GetStream();
        var answer = new StringBuilder();
        var buffer = new byte[512];
        try
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET /version HTTP/1.1\r\nHost: 127.0.0.1:{_port}\r\n\r\n"));

            // The answer to a request without the secret is short and has a body of known length: read to its end.
            while (!answer.ToString().Contains("\"Unauthorized\"}", StringComparison.Ordinal))
            {
                var read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                if (read == 0)
                {
                    return null;
                }

                answer.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }
        }
        catch (IOException)
        {
            return null;
        }

        return int.Parse(answer.ToString().AsSpan(9, 3), System.Globalization.CultureInfo.InvariantCulture);
    }

    [Fact]
    public async Task A_request_addressed_to_another_host_name_is_refused_before_anything_else()
    {
        var grant = await OpenAsync();
        using var request = Engine(HttpMethod.Get, "/version", grant.Secret);
        request.Headers.Host = "evil.example";

        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_engine.Requests);
    }

    [Fact]
    public async Task A_live_stream_is_relayed_over_a_websocket_with_the_secret_in_the_query_and_stripped_before_the_engine()
    {
        var grant = await OpenAsync();
        using var socket = new ClientWebSocket();
        socket.Options.Proxy = null;
        socket.Options.SetRequestHeader("Origin", $"http://127.0.0.1:{_port}");

        await socket.ConnectAsync(new Uri($"ws://127.0.0.1:{_port}/traffic?token={grant.Secret}&level=info"), CancellationToken.None);
        var buffer = new byte[256];
        var received = await socket.ReceiveAsync(buffer, CancellationToken.None);

        Assert.Equal("""{"up":1,"down":2}""", Encoding.UTF8.GetString(buffer, 0, received.Count));
        var seen = Assert.Single(_engine.Requests);
        Assert.Equal("/traffic?level=info", seen.PathAndQuery);
        Assert.Null(seen.Authorization);
        Assert.Null(seen.Origin);
    }

    [Fact]
    public async Task A_websocket_without_the_secret_is_refused_and_a_query_secret_does_not_work_for_ordinary_requests()
    {
        var grant = await OpenAsync();
        using var socket = new ClientWebSocket();
        socket.Options.Proxy = null;

        await Assert.ThrowsAsync<WebSocketException>(() => socket.ConnectAsync(new Uri($"ws://127.0.0.1:{_port}/traffic"), CancellationToken.None));
        var plain = await _browser.GetAsync($"/version?token={grant.Secret}");

        Assert.Equal(HttpStatusCode.Unauthorized, plain.StatusCode);
        Assert.Empty(_engine.Requests);
    }

    [Fact]
    public async Task Closing_stops_the_listener_at_once_and_both_actions_are_audited()
    {
        var grant = await OpenAsync(lifetimeMinutes: 5);
        Assert.Equal(HttpStatusCode.OK, (await _browser.SendAsync(Engine(HttpMethod.Get, "/version", grant.Secret))).StatusCode);

        var closed = await (await _api.PostAsync("/v1/network/engine/ui/close", null)).ReadAsync<EngineUiDto>();
        var closedAgain = await _api.PostAsync("/v1/network/engine/ui/close", null);

        Assert.Equal(EngineUiState.Closed, closed.State);
        Assert.Equal(HttpStatusCode.OK, closedAgain.StatusCode);
        await AssertNothingListensAsync();

        var audit = await (await _api.GetAsync("/v1/platform/audit?limit=3")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(
            [ControlActionKind.CloseEngineUi, ControlActionKind.CloseEngineUi, ControlActionKind.OpenEngineUi],
            audit.Entries.Select(entry => entry.Action));
        Assert.Equal(["Closed", "Open", "Closed"], audit.Entries.Select(entry => entry.PreviousValue));
        Assert.Equal("5 minutes", audit.Entries[2].RequestedValue);
        Assert.All(audit.Entries, entry =>
        {
            Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
            Assert.Equal(ActorKind.AccessToken, entry.Actor.Kind);
            Assert.DoesNotContain(grant.Secret, $"{entry.Target}{entry.RequestedValue}{entry.PreviousValue}{entry.Reason}", StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Opening_again_replaces_the_secret()
    {
        var first = await OpenAsync();
        var second = await OpenAsync();

        Assert.NotEqual(first.Secret, second.Secret);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _browser.SendAsync(Engine(HttpMethod.Get, "/version", first.Secret))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _browser.SendAsync(Engine(HttpMethod.Get, "/version", second.Secret))).StatusCode);
    }

    [Fact]
    public async Task The_engine_ui_closes_by_itself_when_its_time_runs_out()
    {
        var grant = await OpenAsync(lifetimeMinutes: 10);
        Assert.Equal(HttpStatusCode.OK, (await _browser.SendAsync(Engine(HttpMethod.Get, "/version", grant.Secret))).StatusCode);

        _factory.Time.Advance(TimeSpan.FromMinutes(10));

        var status = await (await _api.GetAsync("/v1/network/engine/ui")).ReadAsync<EngineUiDto>();
        Assert.Equal(EngineUiState.Closed, status.State);

        // The listener is stopped by the expiry timer; give that a moment to finish.
        for (var attempt = 0; attempt < 100; attempt++)
        {
            try
            {
                await _browser.GetAsync("/ui/index.html");
                await Task.Delay(50);
            }
            catch (HttpRequestException)
            {
                return;
            }
        }

        Assert.Fail("The gateway was still listening after its grant ran out.");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(481)]
    public async Task A_lifetime_outside_its_bounds_is_refused_and_opens_nothing(int minutes)
    {
        var response = await _api.PostAsync("/v1/network/engine/ui/open", Json.Body(new { lifetimeMinutes = minutes }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertNothingListensAsync();
    }

    [Fact]
    public async Task A_port_that_is_taken_is_reported_as_unavailable_and_audited_as_failed()
    {
        using var squatter = new TcpListener(IPAddress.Loopback, _port);
        squatter.Start();

        var response = await _api.PostAsync("/v1/network/engine/ui/open", Json.Body(new { }));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("in use", (await response.ReadAsync<ProblemDetails>()).Detail, StringComparison.Ordinal);
        var audit = await (await _api.GetAsync("/v1/platform/audit?limit=1")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(ControlOutcome.Failed, audit.Entries[0].Outcome);
    }

    [Fact]
    public async Task A_daemon_that_was_not_configured_to_offer_the_engine_ui_cannot_open_it()
    {
        await using var plain = new DaemonFactory();
        using var client = await plain.CreateClientAsync(All);

        var response = await client.PostAsync("/v1/network/engine/ui/open", Json.Body(new { }));
        var status = await (await client.GetAsync("/v1/network/engine/ui")).ReadAsync<EngineUiDto>();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(EngineUiState.Closed, status.State);
    }
}
