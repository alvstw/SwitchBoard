using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace SwitchBoard.WebGateway.Tests;

/// <summary>
/// The gateway as a browser meets it: a real listener in front of the dashboard's files and a stand-in daemon.
/// Requests that a well-behaved client would never send are written to the socket by hand.
/// </summary>
public sealed class WebGatewayTests : IAsyncLifetime
{
    private const string Token = "Bearer sb_0123456789abcdef0123456789abcdef_secretsecretsecretsecretsecretsecretsecret1";

    private readonly string _dashboard = Directory.CreateTempSubdirectory("switchboard-dashboard-").FullName;
    private readonly int _port = FreePort();
    private readonly HttpClient _browser = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false });

    private FakeDaemon _daemon = null!;
    private WebApplication _gateway = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(_dashboard, "assets"));
        File.WriteAllText(Path.Combine(_dashboard, "index.html"), """<!doctype html><title>SwitchBoard</title><script type="module" src="/assets/index-Bpi9Jq36.js"></script>""");
        File.WriteAllText(Path.Combine(_dashboard, "assets", "index-Bpi9Jq36.js"), "console.log('dashboard')");
        File.WriteAllText(Path.Combine(_dashboard, "assets", "index-Bpi9Jq36.css"), "body{}");
        File.WriteAllText(Path.Combine(_dashboard, ".DS_Store"), "finder");
        File.WriteAllText(Path.Combine(_dashboard, ".env"), "SECRET=1");
        File.WriteAllText(Path.Combine(_dashboard, "notes.unknowntype"), "not a web file");
        File.WriteAllText(Path.Combine(_dashboard, "..", Path.GetFileName(_dashboard) + "-outside.txt"), "outside the dashboard");

        _daemon = await FakeDaemon.StartAsync();
        _gateway = Build(_port, _daemon.Port, _dashboard);
        await _gateway.StartAsync();
        _browser.BaseAddress = new Uri($"http://127.0.0.1:{_port}");
    }

    public async Task DisposeAsync()
    {
        _browser.Dispose();
        await _gateway.DisposeAsync();
        await _daemon.DisposeAsync();
        Directory.Delete(_dashboard, recursive: true);
        File.Delete(_dashboard + "-outside.txt");
    }

    private static WebApplication Build(int port, int daemonPort, string dashboard) => WebGatewayHost.Build([], builder =>
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Web:Port"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Web:DaemonPort"] = daemonPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Web:DashboardDirectory"] = dashboard,

            // Tried, to see that it is not honoured.
            ["AllowedHosts"] = "*",
        }));

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private HttpRequestMessage Call(HttpMethod method, string target, string? body = null)
    {
        var request = new HttpRequestMessage(method, target);
        request.Headers.TryAddWithoutValidation("Authorization", Token);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }

        return request;
    }

    /// <summary>Sends exactly these bytes, as no HTTP client library would, and returns the status and the whole answer.</summary>
    private async Task<(int Status, string Answer)> RawAsync(string request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, _port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request.ReplaceLineEndings("\r\n")));

        using var reader = new StreamReader(stream, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync();
        return (int.Parse(answer.AsSpan(9, 3), System.Globalization.CultureInfo.InvariantCulture), answer);
    }

    private string RawGet(string target, string? host = null) =>
        $"GET {target} HTTP/1.1\nHost: {host ?? $"127.0.0.1:{_port}"}\nAuthorization: {Token}\nConnection: close\n\n";

    [Fact]
    public async Task The_dashboard_is_served_at_the_root_under_a_policy_that_confines_it()
    {
        using var response = await _browser.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType!.MediaType);
        Assert.Contains("<title>SwitchBoard</title>", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        Assert.Equal(WebGatewayHost.ContentSecurityPolicy, response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Contains("script-src 'self'", WebGatewayHost.ContentSecurityPolicy, StringComparison.Ordinal);
        Assert.Contains("connect-src 'self'", WebGatewayHost.ContentSecurityPolicy, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", WebGatewayHost.ContentSecurityPolicy, StringComparison.Ordinal);
        Assert.DoesNotContain("unsafe", WebGatewayHost.ContentSecurityPolicy, StringComparison.Ordinal);
        Assert.DoesNotContain("*", WebGatewayHost.ContentSecurityPolicy, StringComparison.Ordinal);

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("same-origin", response.Headers.GetValues("Cross-Origin-Opener-Policy").Single());
        Assert.Equal("same-origin", response.Headers.GetValues("Cross-Origin-Resource-Policy").Single());
        Assert.Equal("no-cache", response.Headers.CacheControl!.ToString());
        Assert.False(response.Headers.Contains("Server"));
        Assert.Empty(_daemon.Seen);
    }

    [Fact]
    public async Task Built_files_are_served_and_may_be_kept_because_their_names_change_with_their_content()
    {
        using var script = await _browser.GetAsync("/assets/index-Bpi9Jq36.js");
        using var style = await _browser.GetAsync("/assets/index-Bpi9Jq36.css");

        Assert.Equal("text/javascript", script.Content.Headers.ContentType!.MediaType);
        Assert.Equal("text/css", style.Content.Headers.ContentType!.MediaType);
        Assert.Equal("public, max-age=31536000, immutable", script.Headers.CacheControl!.ToString());
        Assert.Equal("nosniff", script.Headers.GetValues("X-Content-Type-Options").Single());
    }

    // SECURITY INVARIANT: only files that are really the dashboard's are served.
    [Theory]
    [InlineData("/.DS_Store")]
    [InlineData("/.env")]
    [InlineData("/notes.unknowntype")]
    [InlineData("/assets/")]
    [InlineData("/assets")]
    [InlineData("/missing.js")]
    [InlineData("/index.html/")]
    [InlineData("/appsettings.json")]
    public async Task Nothing_else_in_the_dashboards_directory_is_served(string path)
    {
        using var response = await _browser.GetAsync(path);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(_daemon.Seen);
    }

    [Theory]
    [InlineData("/../{0}-outside.txt")]
    [InlineData("/assets/../../{0}-outside.txt")]
    [InlineData("/%2e%2e/{0}-outside.txt")]
    [InlineData("/assets/%2e%2e/%2e%2e/{0}-outside.txt")]
    [InlineData("/..%2f{0}-outside.txt")]
    [InlineData("/assets/..%5c..%5c{0}-outside.txt")]
    public async Task Nothing_outside_the_dashboards_directory_can_be_reached(string pattern)
    {
        var (status, answer) = await RawAsync(RawGet(string.Format(System.Globalization.CultureInfo.InvariantCulture, pattern, Path.GetFileName(_dashboard))));

        Assert.True(status is 400 or 404, answer);
        Assert.DoesNotContain("outside the dashboard", answer, StringComparison.Ordinal);
        Assert.Empty(_daemon.Seen);
    }

    [Theory]
    [InlineData("POST", "/")]
    [InlineData("PUT", "/index.html")]
    [InlineData("DELETE", "/assets/index-Bpi9Jq36.js")]
    [InlineData("OPTIONS", "/")]
    public async Task The_dashboards_files_can_only_be_read(string method, string path)
    {
        using var response = await _browser.SendAsync(new HttpRequestMessage(new HttpMethod(method), path));

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    // SECURITY INVARIANT: the gateway adds nothing to a request and vouches for nothing.
    [Fact]
    public async Task An_api_call_reaches_the_daemon_with_the_callers_own_token_and_nothing_the_gateway_made_up()
    {
        using var request = Call(HttpMethod.Get, "/v1/engine");
        request.Headers.TryAddWithoutValidation("Cookie", "tracking=1");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "10.0.0.9");
        request.Headers.TryAddWithoutValidation("Forwarded", "for=10.0.0.9");
        request.Headers.TryAddWithoutValidation("X-Real-IP", "10.0.0.9");

        using var response = await _browser.SendAsync(request);

        var seen = Assert.Single(_daemon.Seen);
        Assert.Equal(("GET", "/v1/engine"), (seen.Method, seen.Target));
        Assert.Equal(Token, seen.Headers["Authorization"]);
        Assert.Equal($"127.0.0.1:{_daemon.Port}", seen.Headers["Host"]);
        Assert.DoesNotContain(seen.Headers.Keys, name => name is "Cookie" or "Forwarded" or "X-Real-IP" || name.StartsWith("X-Forwarded", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_call_without_a_token_reaches_the_daemon_without_one()
    {
        using var response = await _browser.GetAsync("/v1/engine");

        Assert.False(Assert.Single(_daemon.Seen).Headers.ContainsKey("Authorization"));
    }

    [Fact]
    public async Task A_change_is_passed_on_exactly_as_it_was_asked_for()
    {
        using var request = Call(HttpMethod.Put, "/v1/routing/proxy-groups/My%20Group/selection", """{"proxy":"tokyo"}""");
        request.Headers.TryAddWithoutValidation("Origin", $"http://127.0.0.1:{_port}");
        request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "same-origin");

        using var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var seen = Assert.Single(_daemon.Seen);
        Assert.Equal(("PUT", "/v1/routing/proxy-groups/My%20Group/selection"), (seen.Method, seen.Target));
        Assert.Equal("""{"proxy":"tokyo"}""", seen.Body);
        Assert.Equal("application/json; charset=utf-8", seen.Headers["Content-Type"]);
        Assert.Equal("17", seen.Headers["Content-Length"]);
        Assert.False(seen.Headers.ContainsKey("Origin"));
    }

    [Fact]
    public async Task A_query_and_the_health_check_are_passed_on_too()
    {
        using var audit = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/admin/control-audit?limit=5"));
        using var health = await _browser.GetAsync("/health");

        Assert.Equal(["/v1/admin/control-audit?limit=5", "/health"], _daemon.Seen.Select(seen => seen.Target));
        Assert.Equal("""{"status":"Healthy"}""", await health.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task What_the_daemon_answers_comes_back_without_cookies_cross_origin_permissions_or_its_name_and_is_not_kept()
    {
        using var response = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/engine"));

        Assert.Equal("""{"version":"v1.19.31","mode":"Rule"}""", await response.Content.ReadAsStringAsync());
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.False(response.Headers.Contains("Server"));
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.DoesNotContain(response.Headers, header => header.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
    }

    [Fact]
    public async Task What_the_daemon_refuses_is_passed_back_as_the_daemon_said_it()
    {
        using var unauthenticated = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/refused"));
        using var conflict = await _browser.SendAsync(Call(HttpMethod.Put, "/v1/conflict", "{}"));

        Assert.Equal(HttpStatusCode.Unauthorized, unauthenticated.StatusCode);
        Assert.Equal("Bearer", unauthenticated.Headers.WwwAuthenticate.Single().Scheme);
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        Assert.Contains("\"detail\":\"refused\"", await conflict.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: only the API's own routes are passed on.
    [Theory]
    [InlineData("/scalar")]
    [InlineData("/scalar/v1")]
    [InlineData("/openapi/v1.json")]
    [InlineData("/v2/engine")]
    [InlineData("/v1")]
    [InlineData("/V1/engine")]
    [InlineData("/healthz")]
    [InlineData("/health/")]
    [InlineData("/health/live")]
    [InlineData("/api/v1/engine")]
    public async Task Nothing_but_the_apis_own_routes_reaches_the_daemon(string path)
    {
        using var response = await _browser.SendAsync(Call(HttpMethod.Get, path));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(_daemon.Seen);
    }

    [Theory]
    [InlineData("/v1/../scalar")]
    [InlineData("/v1/%2e%2e/scalar")]
    [InlineData("/v1/engine/../../openapi/v1.json")]
    [InlineData("//v1/engine")]
    [InlineData("/./scalar")]
    public async Task A_path_cannot_be_dressed_up_as_an_api_route(string target)
    {
        var (status, answer) = await RawAsync(RawGet(target));

        Assert.True(status is 400 or 404, answer);
        Assert.Empty(_daemon.Seen);
    }

    [Fact]
    public async Task Whatever_is_passed_on_stays_beneath_the_apis_prefix()
    {
        await RawAsync(RawGet("/v1/..%2Fscalar"));
        await RawAsync(RawGet("/v1/%2Fscalar"));
        await RawAsync(RawGet("/v1/engine?next=/scalar"));

        Assert.All(_daemon.Seen, seen => Assert.StartsWith("/v1/", seen.Target, StringComparison.Ordinal));
        Assert.DoesNotContain(_daemon.Seen, seen => seen.Target.StartsWith("/v1/../", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: a call a browser says comes from another page stops at the gateway, whatever it carries.
    [Theory]
    [InlineData("Origin", "http://evil.example")]
    [InlineData("Origin", "http://127.0.0.1:5173")]
    [InlineData("Origin", "http://localhost")]
    [InlineData("Origin", "null")]
    [InlineData("Sec-Fetch-Site", "cross-site")]
    [InlineData("Sec-Fetch-Site", "same-site")]
    public async Task A_call_from_another_page_stops_at_the_gateway(string header, string value)
    {
        using var request = Call(HttpMethod.Put, "/v1/routing/proxy-groups/Exit/selection", """{"proxy":"tokyo"}""");
        request.Headers.TryAddWithoutValidation(header, value);

        using var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_daemon.Seen);
        Assert.DoesNotContain(response.Headers, sent => sent.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_preflight_is_never_answered_so_no_other_page_is_ever_told_it_may_send_a_token()
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, "/v1/engine");
        request.Headers.TryAddWithoutValidation("Origin", "http://evil.example");
        request.Headers.TryAddWithoutValidation("Access-Control-Request-Method", "GET");
        request.Headers.TryAddWithoutValidation("Access-Control-Request-Headers", "authorization");

        using var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.DoesNotContain(response.Headers, sent => sent.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(_daemon.Seen);
    }

    // SECURITY INVARIANT: requests addressed to any other host name are refused, and no setting widens that.
    [Theory]
    [InlineData("evil.example")]
    [InlineData("127.0.0.1.evil.example")]
    [InlineData("192.168.1.20")]
    public async Task A_request_addressed_to_another_name_is_refused_even_though_a_setting_asked_for_any(string host)
    {
        var (page, _) = await RawAsync(RawGet("/", host));
        var (api, _) = await RawAsync(RawGet("/v1/engine", host));

        Assert.Equal(400, page);
        Assert.Equal(400, api);
        Assert.Empty(_daemon.Seen);
    }

    [Fact]
    public async Task The_names_of_this_machine_are_accepted()
    {
        var (byName, _) = await RawAsync(RawGet("/", $"localhost:{_port}"));
        var (byAddress, _) = await RawAsync(RawGet("/", $"127.0.0.1:{_port}"));

        Assert.Equal(200, byName);
        Assert.Equal(200, byAddress);
    }

    [Fact]
    public async Task A_body_larger_than_the_api_ever_needs_or_of_unstated_length_is_not_passed_on()
    {
        using var large = await _browser.SendAsync(Call(HttpMethod.Put, "/v1/routing/proxy-groups/Exit/selection", new string('x', 70_000)));

        var (chunked, _) = await RawAsync($"PUT /v1/routing/proxy-groups/Exit/selection HTTP/1.1\nHost: 127.0.0.1:{_port}\nTransfer-Encoding: chunked\nConnection: close\n\n2\n{{}}\n0\n\n");

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
        Assert.Equal(411, chunked);
        Assert.Empty(_daemon.Seen);
    }

    [Fact]
    public async Task When_the_daemon_is_not_running_the_dashboard_still_loads_and_is_told_so()
    {
        await _daemon.StopAsync();

        using var page = await _browser.GetAsync("/");
        using var call = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/engine"));

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal(HttpStatusCode.BadGateway, call.StatusCode);
        Assert.Equal("application/problem+json", call.Content.Headers.ContentType!.MediaType);
        Assert.Contains("\"title\":\"The daemon did not answer.\"", await call.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the gateway listens on loopback only.
    [Fact]
    public void The_gateway_listens_on_loopback_only()
    {
        Assert.Equal([$"http://localhost:{_port}"], _gateway.Urls);

        // Asked of the system itself: every socket that listens on the gateway's port is bound to loopback.
        // Trying to connect to the machine's other addresses would prove nothing on a machine whose traffic runs
        // through a tunnel, because a transparent proxy accepts a connection to any port.
        var listening = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
            .GetActiveTcpListeners()
            .Where(endpoint => endpoint.Port == _port)
            .Select(endpoint => endpoint.Address)
            .ToList();

        Assert.NotEmpty(listening);
        Assert.All(listening, address => Assert.True(IPAddress.IsLoopback(address), $"The gateway also listens on {address}."));
    }

    [Fact]
    public void Without_the_dashboards_files_the_gateway_does_not_start()
    {
        var refusal = Assert.Throws<OptionsValidationException>(() => Build(FreePort(), _daemon.Port, Path.Combine(_dashboard, "absent")));

        Assert.Contains("The dashboard was not found.", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_gateway_cannot_be_given_the_daemons_own_port()
    {
        var port = FreePort();

        Assert.Throws<OptionsValidationException>(() => Build(port, port, _dashboard));
    }
}
