using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace SwitchBoard.WebGateway.Tests;

/// <summary>
/// One gateway in front of the dashboard's files and a stand-in daemon, with throwaway identities, started
/// once and used by a whole class of tests. Making an identity ready to serve with is slow on a Mac, so it is
/// done once and not for every test; what a test could see of another is forgotten between them.
/// </summary>
public sealed class GatewayUnderTest : IAsyncLifetime
{
    public string Dashboard { get; } = Directory.CreateTempSubdirectory("switchboard-dashboard-").FullName;

    public int Port { get; } = FreePort();

    internal TestIdentities Identities { get; } = new();

    internal RequestActivities Activities { get; } = new();

    internal RecordingLoggerProvider Log { get; } = new();

    internal FakeDaemon Daemon { get; private set; } = null!;

    public WebApplication Gateway { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(Dashboard, "assets"));
        File.WriteAllText(Path.Combine(Dashboard, "index.html"), """<!doctype html><title>SwitchBoard</title><script type="module" src="/assets/index-Bpi9Jq36.js"></script>""");
        File.WriteAllText(Path.Combine(Dashboard, "assets", "index-Bpi9Jq36.js"), "console.log('dashboard')");
        File.WriteAllText(Path.Combine(Dashboard, "assets", "index-Bpi9Jq36.css"), "body{}");
        File.WriteAllText(Path.Combine(Dashboard, ".DS_Store"), "finder");
        File.WriteAllText(Path.Combine(Dashboard, ".env"), "SECRET=1");
        File.WriteAllText(Path.Combine(Dashboard, "notes.unknowntype"), "not a web file");
        File.WriteAllText(Path.Combine(Dashboard, "..", Path.GetFileName(Dashboard) + "-outside.txt"), "outside the dashboard");

        Daemon = await FakeDaemon.StartAsync(Identities.Daemon);
        Gateway = Build(Port, Daemon.Port, Dashboard, builder => builder.Services.AddSingleton<IStartupFilter>(Activities));

        // Beside the gateway's own console, under the gateway's own levels: what this hears is what is written.
        Gateway.Services.GetRequiredService<ILoggerFactory>().AddProvider(Log);
        await Gateway.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await Gateway.DisposeAsync();
        await Daemon.DisposeAsync();
        Identities.Dispose();
        Directory.Delete(Dashboard, recursive: true);
        File.Delete(Dashboard + "-outside.txt");
    }

    /// <summary>One more of these, started, for a test that has to break its gateway or its daemon.</summary>
    public static async Task<GatewayUnderTest> StartedAsync()
    {
        var own = new GatewayUnderTest();
        await own.InitializeAsync();
        return own;
    }

    /// <summary>What one test left for the next to see is forgotten.</summary>
    public void Forget()
    {
        lock (Daemon.Seen)
        {
            Daemon.Seen.Clear();
        }

        Log.Entries.Clear();
        Activities.Seen.Clear();
    }

    internal WebApplication Build(int port, int daemonPort, string dashboard, Action<WebApplicationBuilder>? watch = null) => WebGatewayHost.Build([], builder =>
    {
        builder.Configuration.AddInMemoryCollection(Identities.GatewaySettings());
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Web:Port"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Web:DaemonPort"] = daemonPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Web:DashboardDirectory"] = dashboard,

            // Tried, to see that it is not honoured.
            ["AllowedHosts"] = "*",
        });
        watch?.Invoke(builder);
    });

    internal static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}

/// <summary>
/// The gateway as a browser meets it: a real listener in front of the dashboard's files and a stand-in daemon.
/// Requests that a well-behaved client would never send are written to the socket by hand.
/// </summary>
public sealed class WebGatewayTests : IClassFixture<GatewayUnderTest>, IDisposable
{
    private const string Token = "Bearer sb_0123456789abcdef0123456789abcdef_secretsecretsecretsecretsecretsecretsecret1";

    private readonly GatewayUnderTest _running;
    private readonly string _dashboard;
    private readonly int _port;
    private readonly TestIdentities _identities;
    private readonly List<IDisposable> _kept = [];
    private readonly HttpClient _browser;
    private readonly RequestActivities _activities;
    private readonly RecordingLoggerProvider _log;
    private readonly FakeDaemon _daemon;
    private readonly WebApplication _gateway;

    public WebGatewayTests(GatewayUnderTest running)
    {
        _running = running;
        _dashboard = running.Dashboard;
        _port = running.Port;
        _identities = running.Identities;
        _activities = running.Activities;
        _log = running.Log;
        _daemon = running.Daemon;
        _gateway = running.Gateway;

        // A browser of this test's own, so that no connection it keeps is still open in the next test.
        _browser = _identities.Browser(_port);
        running.Forget();
    }

    public void Dispose()
    {
        _browser.Dispose();
        _kept.ForEach(kept => kept.Dispose());
    }

    private WebApplication Build(int port, int daemonPort, string dashboard, Action<WebApplicationBuilder>? watch = null) => _running.Build(port, daemonPort, dashboard, watch);

    private static int FreePort() => GatewayUnderTest.FreePort();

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
        await using var stream = await _identities.SecureAsync(client.GetStream());
        await stream.WriteAsync(Encoding.ASCII.GetBytes(request.ReplaceLineEndings("\r\n")));

        using var reader = new StreamReader(stream, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync();
        return (int.Parse(answer.AsSpan(9, 3), System.Globalization.CultureInfo.InvariantCulture), answer);
    }

    private string RawGet(string target, string? host = null) =>
        $"GET {target} HTTP/1.1\nHost: {host ?? $"{TestIdentities.DashboardName}:{_port}"}\nAuthorization: {Token}\nConnection: close\n\n";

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
        using var request = Call(HttpMethod.Get, "/v1/network/engine");
        request.Headers.TryAddWithoutValidation("Cookie", "tracking=1");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "10.0.0.9");
        request.Headers.TryAddWithoutValidation("Forwarded", "for=10.0.0.9");
        request.Headers.TryAddWithoutValidation("X-Real-IP", "10.0.0.9");

        using var response = await _browser.SendAsync(request);

        var seen = Assert.Single(_daemon.Seen);
        Assert.Equal(("GET", "/v1/network/engine"), (seen.Method, seen.Target));
        Assert.Equal(Token, seen.Headers["Authorization"]);
        Assert.Equal($"127.0.0.1:{_daemon.Port}", seen.Headers["Host"]);
        Assert.DoesNotContain(seen.Headers.Keys, name => name is "Cookie" or "Forwarded" or "X-Real-IP" || name.StartsWith("X-Forwarded", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_call_without_a_token_reaches_the_daemon_without_one()
    {
        using var response = await _browser.GetAsync("/v1/network/engine");

        Assert.False(Assert.Single(_daemon.Seen).Headers.ContainsKey("Authorization"));
    }

    [Fact]
    public async Task A_change_is_passed_on_exactly_as_it_was_asked_for()
    {
        using var request = Call(HttpMethod.Put, "/v1/network/routing/proxy-groups/My%20Group/selection", """{"proxy":"tokyo"}""");
        request.Headers.TryAddWithoutValidation("Origin", $"https://{TestIdentities.DashboardName}:{_port}");
        request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "same-origin");

        using var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var seen = Assert.Single(_daemon.Seen);
        Assert.Equal(("PUT", "/v1/network/routing/proxy-groups/My%20Group/selection"), (seen.Method, seen.Target));
        Assert.Equal("""{"proxy":"tokyo"}""", seen.Body);
        Assert.Equal("application/json; charset=utf-8", seen.Headers["Content-Type"]);
        Assert.Equal("17", seen.Headers["Content-Length"]);
        Assert.False(seen.Headers.ContainsKey("Origin"));
    }

    [Fact]
    public async Task A_query_and_the_health_check_are_passed_on_too()
    {
        using var audit = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/platform/audit?limit=5"));
        using var health = await _browser.GetAsync("/health");

        Assert.Equal(["/v1/platform/audit?limit=5", "/health"], _daemon.Seen.Select(seen => seen.Target));
        Assert.Equal("""{"status":"Healthy"}""", await health.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task What_the_daemon_answers_comes_back_without_cookies_cross_origin_permissions_or_its_name_and_is_not_kept()
    {
        using var response = await _browser.SendAsync(Call(HttpMethod.Get, "/v1/network/engine"));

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
    [InlineData("/api/v1/network/engine")]
    public async Task Nothing_but_the_apis_own_routes_reaches_the_daemon(string path)
    {
        using var response = await _browser.SendAsync(Call(HttpMethod.Get, path));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(_daemon.Seen);
    }

    [Theory]
    [InlineData("/v1/../scalar")]
    [InlineData("/v1/%2e%2e/scalar")]
    [InlineData("/v1/network/engine/../../../openapi/v1.json")]
    [InlineData("//v1/network/engine")]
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
        await RawAsync(RawGet("/v1/network/engine?next=/scalar"));

        Assert.All(_daemon.Seen, seen => Assert.StartsWith("/v1/", seen.Target, StringComparison.Ordinal));
        Assert.DoesNotContain(_daemon.Seen, seen => seen.Target.StartsWith("/v1/../", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: a call a browser says comes from another page stops at the gateway, whatever it carries.
    [Theory]
    [InlineData("Origin", "http://evil.example")]
    [InlineData("Origin", "http://127.0.0.1:5173")]
    [InlineData("Origin", "http://localhost")]
    [InlineData("Origin", "http://switchboard.localhost")]
    [InlineData("Origin", "https://switchboard.localhost")]
    [InlineData("Origin", "https://localhost")]
    [InlineData("Origin", "null")]
    [InlineData("Sec-Fetch-Site", "cross-site")]
    [InlineData("Sec-Fetch-Site", "same-site")]
    public async Task A_call_from_another_page_stops_at_the_gateway(string header, string value)
    {
        using var request = Call(HttpMethod.Put, "/v1/network/routing/proxy-groups/Exit/selection", """{"proxy":"tokyo"}""");
        request.Headers.TryAddWithoutValidation(header, value);

        using var response = await _browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(_daemon.Seen);
        Assert.DoesNotContain(response.Headers, sent => sent.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_preflight_is_never_answered_so_no_other_page_is_ever_told_it_may_send_a_token()
    {
        using var request = new HttpRequestMessage(HttpMethod.Options, "/v1/network/engine");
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
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("[::1]")]
    [InlineData("other.localhost")]
    [InlineData("switchboard.localhost.evil.example")]
    public async Task A_request_addressed_to_another_name_is_refused_even_though_a_setting_asked_for_any(string host)
    {
        var (page, _) = await RawAsync(RawGet("/", host));
        var (api, _) = await RawAsync(RawGet("/v1/network/engine", host));

        Assert.Equal(400, page);
        Assert.Equal(400, api);
        Assert.Empty(_daemon.Seen);
    }

    // The dashboard has one name, which is the one its certificate answers to. It is answered with and without
    // the port, in any case of letters, and under no other name.
    [Fact]
    public async Task The_dashboards_own_name_is_the_one_that_is_answered()
    {
        var (byName, _) = await RawAsync(RawGet("/", $"switchboard.localhost:{_port}"));
        var (inCapitals, _) = await RawAsync(RawGet("/", $"SwitchBoard.LocalHost:{_port}"));

        Assert.Equal(200, byName);
        Assert.Equal(200, inCapitals);
    }

    [Fact]
    public async Task A_body_larger_than_the_api_ever_needs_or_of_unstated_length_is_not_passed_on()
    {
        // The gateway refuses by the stated length and reads none of the body. A client that sends it all the
        // same finds the connection closed under it; one that waits to be told reads the refusal.
        using var asked = Call(HttpMethod.Put, "/v1/network/routing/proxy-groups/Exit/selection", new string('x', 70_000));
        asked.Headers.ExpectContinue = true;
        using var large = await _browser.SendAsync(asked);

        var (chunked, _) = await RawAsync($"PUT /v1/network/routing/proxy-groups/Exit/selection HTTP/1.1\nHost: {TestIdentities.DashboardName}:{_port}\nTransfer-Encoding: chunked\nConnection: close\n\n2\n{{}}\n0\n\n");

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
        Assert.Equal(411, chunked);
        Assert.Empty(_daemon.Seen);
    }

    [Fact]
    public async Task When_the_daemon_is_not_running_the_dashboard_still_loads_and_is_told_so()
    {
        var own = await GatewayUnderTest.StartedAsync();
        try
        {
            await own.Daemon.StopAsync();
            using var browser = own.Identities.Browser(own.Port);

            using var page = await browser.GetAsync("/");
            using var call = await browser.SendAsync(Call(HttpMethod.Get, "/v1/network/engine"));

            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Equal(HttpStatusCode.BadGateway, call.StatusCode);
            Assert.Equal("application/problem+json", call.Content.Headers.ContentType!.MediaType);
            Assert.Contains("\"title\":\"The daemon did not answer.\"", await call.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
        finally
        {
            await own.DisposeAsync();
        }
    }

    // SECURITY INVARIANT: the gateway passes a call on only to the daemon whose key it holds. Something else
    // on the daemon's port, with a key of its own or with none, is sent nothing: not the token, not the path.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_took_the_daemons_port_is_sent_nothing_whether_it_speaks_tls_with_another_key_or_none(bool speaksTls)
    {
        await using var standIn = await FakeDaemon.StartAsync(speaksTls ? SwitchBoard.Transport.TransportIdentity.Make(SwitchBoard.Transport.CertificateScope.Daemon, DateTimeOffset.UtcNow) : null);
        var port = FreePort();
        await using var gateway = Build(port, standIn.Port, _dashboard);
        await gateway.StartAsync();
        using var browser = _identities.Browser(port);

        using var call = await browser.SendAsync(Call(HttpMethod.Get, "/v1/network/engine"));
        using var changed = await browser.SendAsync(Call(HttpMethod.Put, "/v1/network/routing/proxy-groups/Exit/selection", """{"proxy":"tokyo"}"""));

        Assert.Equal(HttpStatusCode.BadGateway, call.StatusCode);
        Assert.Equal(HttpStatusCode.BadGateway, changed.StatusCode);
        Assert.Empty(standIn.Seen);
    }

    // SECURITY INVARIANT: the dashboard is served over TLS and in no other way.
    [Fact]
    public async Task A_plain_request_to_the_gateways_port_gets_no_answer()
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, _port);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {TestIdentities.DashboardName}:{_port}\r\nConnection: close\r\n\r\n"));

        using var reader = new StreamReader(stream, Encoding.ASCII);
        var answer = await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.DoesNotContain("HTTP/1.1", answer, StringComparison.Ordinal);
        Assert.DoesNotContain("SwitchBoard", answer, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the gateway serves only with a certificate of the dashboard's kind, and passes
    // nothing on without the daemon's. Given the daemon's identity as its own, or no certificate of the
    // daemon's to bind to, it does not start.
    [Fact]
    public void A_gateway_with_the_wrong_identity_or_none_or_no_daemon_to_bind_to_does_not_start()
    {
        var daemonsKey = _identities.Keep("daemons-own.key", _identities.Daemon.KeyPem, key: true);
        Dictionary<string, string?> asDaemon = new() { ["Transport:Certificate"] = _identities.DaemonCertificate, ["Transport:Key"] = daemonsKey };
        Dictionary<string, string?> withNone = new() { ["Transport:Certificate"] = string.Empty, ["Transport:Key"] = string.Empty };

        // Refused when the gateway is put together, before it listens to anything.
        var wider = Assert.Throws<OptionsValidationException>(() => Build(FreePort(), _daemon.Port, _dashboard, builder => builder.Configuration.AddInMemoryCollection(asDaemon)));
        var absent = Assert.Throws<OptionsValidationException>(() => Build(FreePort(), _daemon.Port, _dashboard, builder => builder.Configuration.AddInMemoryCollection(withNone)));
        var unbound = Assert.Throws<OptionsValidationException>(() => Build(FreePort(), _daemon.Port, _dashboard, builder => builder.Configuration["Web:DaemonCertificate"] = Path.Combine(_dashboard, "absent.crt")));

        Assert.Contains(wider.Failures, failure => failure.Contains("may answer to switchboard.localhost and nothing else", StringComparison.Ordinal));
        Assert.Contains(absent.Failures, failure => failure.Contains("No certificate is named", StringComparison.Ordinal));
        Assert.Contains("The daemon's certificate was not found", unbound.Message, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the gateway listens where it says and nowhere else. The server would read more
    // listeners from its settings; it is given none to read.
    [Fact]
    public async Task No_setting_adds_a_way_in()
    {
        var port = FreePort();
        var added = FreePort();
        await using var asked = Build(port, _daemon.Port, _dashboard, builder => builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kestrel:Endpoints:Plain:Url"] = $"http://127.0.0.1:{added}",
            ["urls"] = $"http://127.0.0.1:{added}",
        }));
        await asked.StartAsync();

        Assert.Equal([$"https://localhost:{port}"], asked.Urls);
        using var probe = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() => probe.ConnectAsync(IPAddress.Loopback, added));
    }

    // An installed gateway keeps its own log, in a directory of its own, and what it has to say goes there.
    [Fact]
    public async Task Given_a_directory_the_gateway_keeps_its_own_log_there()
    {
        var logs = Path.Combine(_dashboard, "..", Path.GetFileName(_dashboard) + "-logs");
        var port = FreePort();
        try
        {
            await using (var kept = Build(port, _daemon.Port, _dashboard, builder => builder.Configuration["Web:LogDirectory"] = logs))
            {
                await kept.StartAsync();
                using var browser = _identities.Browser(port);
                using var page = await browser.GetAsync("/");
                Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            }

            var written = File.ReadAllText(Path.Combine(logs, "web.log"));
            Assert.Contains("The dashboard is served at https://switchboard.localhost:", written, StringComparison.Ordinal);
            Assert.Contains(" INF] SwitchBoard.WebGateway.GatewayListenerSetup: ", written, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(logs))
            {
                Directory.Delete(logs, recursive: true);
            }
        }
    }

    [Fact]
    public void The_sizes_of_the_gateways_log_have_a_range_and_one_outside_it_stops_the_gateway()
    {
        var refused = Assert.Throws<OptionsValidationException>(() => Build(FreePort(), _daemon.Port, _dashboard, builder => builder.Configuration["Web:LogFiles"] = "1"));

        Assert.Contains("LogFiles", refused.Message, StringComparison.Ordinal);
    }


    // SECURITY INVARIANT: what arrives at the gateway is bounded before anything reads it. Left alone, the server
    // takes any number of connections and a hundred headers in a request, and keeps an idle one two minutes.
    [Fact]
    public void The_gateways_listener_is_bounded_in_connections_in_headers_and_in_time()
    {
        var limits = _gateway.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;

        Assert.Equal(32, limits.MaxConcurrentConnections);
        Assert.Equal(0, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(64 * 1024, limits.MaxRequestBodySize);
        Assert.Equal(50, limits.MaxRequestHeaderCount);
        Assert.Equal(16 * 1024, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(TimeSpan.FromSeconds(30), limits.KeepAliveTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), limits.RequestHeadersTimeout);
    }

    // The bounds are the gateway's own. Nothing in its settings, a file or the environment, widens one.
    [Fact]
    public async Task No_setting_widens_a_bound()
    {
        await using var asked = Build(FreePort(), _daemon.Port, _dashboard, builder => builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kestrel:Limits:MaxConcurrentConnections"] = "100000",
            ["Kestrel:Limits:MaxConcurrentUpgradedConnections"] = "100000",
            ["Kestrel:Limits:MaxRequestBodySize"] = "1073741824",
            ["Kestrel:Limits:MaxRequestHeaderCount"] = "10000",
            ["Kestrel:Limits:MaxRequestHeadersTotalSize"] = "10485760",
            ["Kestrel:Limits:KeepAliveTimeout"] = "1.00:00:00",
            ["Kestrel:Limits:RequestHeadersTimeout"] = "1.00:00:00",
        }));

        var limits = asked.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;

        Assert.Equal(32, limits.MaxConcurrentConnections);
        Assert.Equal(0, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(64 * 1024, limits.MaxRequestBodySize);
        Assert.Equal(50, limits.MaxRequestHeaderCount);
        Assert.Equal(16 * 1024, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(TimeSpan.FromSeconds(30), limits.KeepAliveTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), limits.RequestHeadersTimeout);
    }

    // The daemon closes a connection that has been idle for thirty seconds. The gateway lets go of one sooner,
    // so it never sends a request on a connection the daemon is closing.
    [Fact]
    public void The_gateway_lets_go_of_an_idle_connection_to_the_daemon_before_the_daemon_closes_it()
    {
        Assert.Equal(TimeSpan.FromSeconds(15), DaemonRelay.IdleConnectionLifetime);
        Assert.True(DaemonRelay.IdleConnectionLifetime < GatewayListenerLimits.KeepAliveTimeout);
    }

    // SECURITY INVARIANT: the listener takes thirty-two connections at once. One more is closed as it arrives
    // and writes nothing to the log, however many there are; it has its turn when another has gone.
    [Fact]
    public async Task The_gateway_takes_no_more_connections_at_once_than_its_bound_and_logs_none_it_turns_away()
    {
        const int Bound = 32;
        var own = await GatewayUnderTest.StartedAsync();
        var held = new List<TcpClient>();
        try
        {
            // Each of these asks for the page and keeps its connection, so each is known to hold a place.
            for (var connection = 0; connection < Bound; connection++)
            {
                var client = new TcpClient();
                held.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, own.Port);
                Assert.Equal(200, await AskAndKeepAsync(client, own));
            }

            var before = own.Log.Entries.Count;
            for (var turnedAway = 0; turnedAway < 40; turnedAway++)
            {
                using var oneMore = new TcpClient();
                await oneMore.ConnectAsync(IPAddress.Loopback, own.Port);
                Assert.Equal(0, await oneMore.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
            }

            Assert.Empty(own.Log.Entries.Skip(before));

            held[0].Dispose();
            for (var attempt = 0; ; attempt++)
            {
                using var later = new TcpClient();
                await later.ConnectAsync(IPAddress.Loopback, own.Port);
                if (await AskAndKeepAsync(later, own) == 200)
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
            await own.DisposeAsync();
        }
    }

    // SECURITY INVARIANT: a request's headers are bounded in number and in size before anything reads them.
    [Theory]
    [InlineData(40, 16, 200)]
    [InlineData(60, 16, 431)]
    [InlineData(4, 2_000, 200)]
    [InlineData(4, 5_000, 431)]
    public async Task A_request_with_more_or_larger_headers_than_the_bound_is_refused(int count, int size, int expected)
    {
        var headers = string.Concat(Enumerable.Range(0, count).Select(header => $"X-Filler-{header}: {new string('v', size)}\n"));

        var (status, _) = await RawAsync($"GET / HTTP/1.1\nHost: {TestIdentities.DashboardName}:{_port}\n{headers}Connection: close\n\n");

        Assert.Equal(expected, status);
        Assert.Empty(_daemon.Seen);
    }

    // The bound on connections is a bound on requests in hand only because a connection carries one request
    // at a time. The other protocol, which carries a hundred, is not spoken here.
    [Fact]
    public async Task A_connection_carries_one_request_at_a_time_because_only_http_1_is_spoken()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };

        // Which protocol is spoken is settled in the handshake, and the gateway offers one.
        await Assert.ThrowsAsync<HttpRequestException>(() => _browser.SendAsync(request));
        using var ordinary = await _browser.GetAsync("/");

        Assert.Equal(HttpVersion.Version11, ordinary.Version);
    }

    // SECURITY INVARIANT: a caller never chooses the trace its request is filed under.
    [Theory]
    [InlineData("/")]
    [InlineData("/v1/network/engine")]
    public async Task The_trace_of_a_request_is_the_gateways_own_whatever_trace_context_the_caller_sends(string path)
    {
        const string CallersTrace = "0af7651916cd43dd8448eb211c80319c";
        using var request = Call(HttpMethod.Get, path);
        request.Headers.Add("traceparent", $"00-{CallersTrace}-b7ad6b7169203331-01");
        request.Headers.Add("tracestate", "callers=state");
        request.Headers.Add("baggage", "callers-key=callers-value");
        request.Headers.Add("Request-Id", $"|{CallersTrace}.1.");
        request.Headers.Add("Correlation-Context", "older-key=older-value");

        using var response = await _browser.SendAsync(request);

        // The request did have an activity, so what follows is said about something.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var activity = Assert.Single(_activities.Seen);
        Assert.Null(activity.ParentId);
        Assert.Equal(default, activity.ParentSpanId);
        Assert.False(activity.HasRemoteParent);
        Assert.NotEqual(CallersTrace, activity.TraceId.ToHexString());
        Assert.Null(activity.TraceStateString);
        Assert.Empty(activity.Baggage);
    }

    /// <summary>
    /// Asks for the page on a connection that stays open and returns the status, or nothing when the connection
    /// was closed without an answer.
    /// </summary>
    private async Task<int?> AskAndKeepAsync(TcpClient client, GatewayUnderTest gateway)
    {
        var answer = new StringBuilder();
        var buffer = new byte[2048];
        try
        {
            // Kept with the test, so that the connection it holds stays open for as long as the test wants it.
            var stream = await gateway.Identities.SecureAsync(client.GetStream()).WaitAsync(TimeSpan.FromSeconds(10));
            _kept.Add(stream);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {TestIdentities.DashboardName}:{gateway.Port}\r\n\r\n"));

            // The page is short and ends with the tag that names its script: read to that.
            while (!answer.ToString().EndsWith("</script>", StringComparison.Ordinal))
            {
                var read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                if (read == 0)
                {
                    return null;
                }

                answer.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }
        }
        catch (Exception closed) when (closed is IOException or System.Security.Authentication.AuthenticationException or TimeoutException)
        {
            return null;
        }

        return int.Parse(answer.ToString().AsSpan(9, 3), System.Globalization.CultureInfo.InvariantCulture);
    }

    // SECURITY INVARIANT: the gateway listens on loopback only.
    [Fact]
    public void The_gateway_listens_on_loopback_only()
    {
        Assert.Equal([$"https://localhost:{_port}"], _gateway.Urls);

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

    // The ranges are checked by code that is generated when the gateway is built, so that a natively compiled
    // gateway checks them as this one does.
    [Theory]
    [InlineData(1023, true)]
    [InlineData(1023, false)]
    [InlineData(65536, false)]
    public void A_port_outside_what_an_unprivileged_program_may_use_is_refused(int value, bool own)
    {
        var refusal = Assert.Throws<OptionsValidationException>(() => own ? Build(value, _daemon.Port, _dashboard) : Build(FreePort(), value, _dashboard));

        Assert.Contains(own ? "WebGatewayOptions.Port " : "WebGatewayOptions.DaemonPort ", refusal.Message, StringComparison.Ordinal);
        Assert.Contains("1024", refusal.Message, StringComparison.Ordinal);
    }

    // A port number that does not exist is refused by the server itself, before the options are looked at.
    [Fact]
    public void A_port_that_does_not_exist_is_refused() =>
        Assert.ThrowsAny<Exception>(() => Build(65536, _daemon.Port, _dashboard));
}

/// <summary>Writes down, at the front of the gateway's pipeline, the activity each request runs under.</summary>
internal sealed class RequestActivities : IStartupFilter
{
    public ConcurrentQueue<Activity> Seen { get; } = [];

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => application =>
    {
        application.Use(async (context, following) =>
        {
            if (Activity.Current is { } activity)
            {
                Seen.Enqueue(activity);
            }

            await following(context);
        });
        next(application);
    };
}

/// <summary>Keeps what the gateway wrote to its log, at the levels the gateway itself lets through.</summary>
internal sealed class RecordingLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<(string Category, LogLevel Level, string Message)> Entries { get; } = [];

    public ILogger CreateLogger(string categoryName) => new Recorder(categoryName, Entries);

    public void Dispose()
    {
    }

    private sealed class Recorder(string category, ConcurrentQueue<(string Category, LogLevel Level, string Message)> entries) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            entries.Enqueue((category, logLevel, formatter(state, exception)));
    }
}
