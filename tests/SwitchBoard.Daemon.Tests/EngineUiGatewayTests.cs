using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using SwitchBoard.Application.Contracts.Engine;
using SwitchBoard.Daemon.Endpoints.Admin;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Domain.Shared.Engine;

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
        var response = await _api.PostAsync("/v1/engine/ui/open", Json.Body(new { lifetimeMinutes }));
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
        var status = await (await _api.GetAsync("/v1/engine/ui")).ReadAsync<EngineUiDto>();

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

        var open = await client.PostAsync("/v1/engine/ui/open", Json.Body(new { }));
        var close = await client.PostAsync("/v1/engine/ui/close", null);

        Assert.Equal(HttpStatusCode.Forbidden, open.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, close.StatusCode);
        await AssertNothingListensAsync();
    }

    [Fact]
    public async Task Opening_starts_a_loopback_listener_and_answers_once_with_a_fresh_secret()
    {
        var response = await _api.PostAsync("/v1/engine/ui/open", Json.Body(new { }));
        var grant = await response.ReadAsync<EngineUiGrantDto>();

        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal(EngineUiState.Open, grant.EngineUi.State);
        Assert.Equal($"http://127.0.0.1:{_port}", grant.EngineUi.Address);
        Assert.Equal($"http://127.0.0.1:{_port}/ui/", grant.EngineUi.Url);
        Assert.Equal(_factory.Time.GetUtcNow().AddMinutes(EngineUiConsts.DefaultLifetimeMinutes), grant.EngineUi.ExpiresAt);
        Assert.True(grant.Secret.Length >= 43);

        var status = await (await _api.GetAsync("/v1/engine/ui")).ReadAsync<EngineUiDto>();
        Assert.Equal(grant.EngineUi, status);
        Assert.DoesNotContain(grant.Secret, await (await _api.GetAsync("/v1/engine/ui")).Content.ReadAsStringAsync(), StringComparison.Ordinal);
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
    public async Task What_could_harm_the_engine_is_refused_and_never_reaches_it(string method, string path)
    {
        var grant = await OpenAsync();

        using var request = Engine(new HttpMethod(method), path, grant.Secret);
        request.Content = new StringContent("""{"payload":"mixed-port: 1"}""", Encoding.UTF8, "application/json");
        var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_engine.Requests);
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

        var closed = await (await _api.PostAsync("/v1/engine/ui/close", null)).ReadAsync<EngineUiDto>();
        var closedAgain = await _api.PostAsync("/v1/engine/ui/close", null);

        Assert.Equal(EngineUiState.Closed, closed.State);
        Assert.Equal(HttpStatusCode.OK, closedAgain.StatusCode);
        await AssertNothingListensAsync();

        var audit = await (await _api.GetAsync("/v1/admin/control-audit?limit=3")).ReadAsync<ListControlAuditResponse>();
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

        var status = await (await _api.GetAsync("/v1/engine/ui")).ReadAsync<EngineUiDto>();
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
        var response = await _api.PostAsync("/v1/engine/ui/open", Json.Body(new { lifetimeMinutes = minutes }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        await AssertNothingListensAsync();
    }

    [Fact]
    public async Task A_port_that_is_taken_is_reported_as_unavailable_and_audited_as_failed()
    {
        using var squatter = new TcpListener(IPAddress.Loopback, _port);
        squatter.Start();

        var response = await _api.PostAsync("/v1/engine/ui/open", Json.Body(new { }));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("in use", (await response.ReadAsync<ProblemDetails>()).Detail, StringComparison.Ordinal);
        var audit = await (await _api.GetAsync("/v1/admin/control-audit?limit=1")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(ControlOutcome.Failed, audit.Entries[0].Outcome);
    }

    [Fact]
    public async Task A_daemon_that_was_not_configured_to_offer_the_engine_ui_cannot_open_it()
    {
        await using var plain = new DaemonFactory();
        using var client = await plain.CreateClientAsync(All);

        var response = await client.PostAsync("/v1/engine/ui/open", Json.Body(new { }));
        var status = await (await client.GetAsync("/v1/engine/ui")).ReadAsync<EngineUiDto>();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(EngineUiState.Closed, status.State);
    }
}
