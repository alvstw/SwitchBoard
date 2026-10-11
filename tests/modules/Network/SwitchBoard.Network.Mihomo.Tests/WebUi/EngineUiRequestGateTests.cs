using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Mihomo.WebUi;

namespace SwitchBoard.Network.Mihomo.Tests.WebUi;

/// <summary>
/// The rules that keep a relay to the engine's controller from becoming a way to do anything to a root process.
/// </summary>
public sealed class EngineUiRequestGateTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly EngineUiAccess Access = EngineUiAccess.Grant(Now, TimeSpan.FromMinutes(30)).Value;

    private static string Bearer => "Bearer " + Access.Secret.Value;

    private static EngineUiVerdict Decide(
        string method,
        string path,
        string? authorization = null,
        string? token = null,
        bool upgrade = false,
        string? host = "127.0.0.1",
        DateTimeOffset? at = null) =>
        EngineUiRequestGate.Decide(Access, at ?? Now, method, path, host, authorization, token, upgrade);

    // What the engine UI needs in order to show the engine's state, and the few changes it may make.
    [Theory]
    [InlineData("GET", "/version")]
    [InlineData("GET", "/configs")]
    [InlineData("HEAD", "/configs")]
    [InlineData("GET", "/proxies")]
    [InlineData("GET", "/proxies/Exit")]
    [InlineData("GET", "/proxies/US%20West")]
    [InlineData("GET", "/proxies/Exit/delay")]
    [InlineData("GET", "/group")]
    [InlineData("GET", "/group/Auto")]
    [InlineData("GET", "/providers/proxies")]
    [InlineData("GET", "/providers/proxies/subscription")]
    [InlineData("GET", "/providers/rules")]
    [InlineData("GET", "/rules")]
    [InlineData("GET", "/connections")]
    [InlineData("GET", "/traffic")]
    [InlineData("GET", "/memory")]
    [InlineData("GET", "/logs")]
    [InlineData("PUT", "/proxies/Exit")]
    [InlineData("PUT", "/proxies/US%20West")]
    [InlineData("DELETE", "/proxies/Auto")]
    [InlineData("DELETE", "/connections")]
    [InlineData("DELETE", "/connections/3f2a")]
    [InlineData("POST", "/cache/fakeip/flush")]
    [InlineData("POST", "/cache/dns/flush")]
    public void What_the_engine_ui_needs_is_relayed_when_the_secret_is_presented(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forward, Decide(method, path, Bearer));
    }

    // SECURITY INVARIANT: a read is relayed because the list names it, not because it is a read. The engine
    // answers reads that change it or act for the caller: the test of a whole group clears a selection a person
    // fixed, a provider's health check tests every proxy it has, and a query has the engine resolve a name.
    [Theory]
    [InlineData("GET", "/group/Auto/delay")]
    [InlineData("HEAD", "/group/Auto/delay")]
    [InlineData("GET", "/providers/proxies/subscription/healthcheck")]
    [InlineData("GET", "/providers/proxies/subscription/tokyo")]
    [InlineData("GET", "/providers/proxies/subscription/tokyo/healthcheck")]
    [InlineData("GET", "/providers/rules/ads")]
    [InlineData("GET", "/providers")]
    [InlineData("GET", "/dns/query")]
    [InlineData("GET", "/dns")]
    [InlineData("GET", "/debug")]
    [InlineData("GET", "/debug/pprof")]
    [InlineData("GET", "/debug/pprof/heap")]
    [InlineData("GET", "/storage/settings")]
    [InlineData("GET", "/cache")]
    [InlineData("GET", "/cache/dns/flush")]
    [InlineData("GET", "/restart")]
    [InlineData("GET", "/upgrade")]
    [InlineData("GET", "/configs/geo")]
    [InlineData("GET", "/proxies/Exit/delay/again")]
    [InlineData("GET", "/connections/3f2a")]
    [InlineData("GET", "/rules/disable")]
    [InlineData("GET", "/")]
    [InlineData("GET", "/Version")]
    [InlineData("GET", "/PROXIES")]
    [InlineData("GET", "/anything-the-engine-may-answer-one-day")]
    public void A_read_that_the_list_does_not_name_is_never_relayed_even_with_the_secret(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forbidden, Decide(method, path, Bearer));
    }

    // The engine's router does not pass over an empty segment, so the gate does not either: a path is on the
    // list as the engine will read it, or it is not on the list.
    [Theory]
    [InlineData("GET", "//version")]
    [InlineData("GET", "/version/")]
    [InlineData("GET", "/proxies/")]
    [InlineData("GET", "/group//delay")]
    [InlineData("GET", "/providers/proxies//healthcheck")]
    [InlineData("GET", "/proxies//Exit")]
    [InlineData("PUT", "/proxies//Exit")]
    [InlineData("PATCH", "//configs")]
    [InlineData("PATCH", "/configs/")]
    [InlineData("POST", "/cache//dns/flush")]
    [InlineData("GET", "version")]
    [InlineData("GET", "")]
    public void A_path_with_an_empty_segment_is_not_a_path_the_list_names(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forbidden, Decide(method, path, Bearer));
    }

    // SECURITY INVARIANT: what is relayed is a list, and nothing joins it unannounced. Every address the engine's
    // controller answers is asked here with every method, and what comes through is exactly what is written
    // below. A change to the gate that relays one thing more fails this test until the line is added, on purpose.
    [Fact]
    public void Of_everything_the_engines_controller_answers_exactly_this_is_relayed()
    {
        string[] everyAddress =
        [
            "/", "/version", "/logs", "/traffic", "/memory",
            "/debug", "/debug/pprof", "/debug/pprof/heap", "/debug/gc",
            "/group", "/group/Auto", "/group/Auto/delay",
            "/configs", "/configs/geo",
            "/proxies", "/proxies/Exit", "/proxies/Exit/delay",
            "/rules", "/rules/disable",
            "/connections", "/connections/3f2a",
            "/providers/proxies", "/providers/proxies/subscription", "/providers/proxies/subscription/healthcheck",
            "/providers/proxies/subscription/tokyo", "/providers/proxies/subscription/tokyo/healthcheck",
            "/providers/rules", "/providers/rules/ads",
            "/cache/fakeip/flush", "/cache/dns/flush",
            "/dns/query", "/restart", "/upgrade", "/upgrade/ui", "/upgrade/geo", "/storage/settings",
        ];
        string[] everyMethod = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"];

        var relayed = everyMethod
            .SelectMany(method => everyAddress.Select(address => (Method: method, Address: address)))
            .Select(request => (Request: $"{request.Method} {request.Address}", Verdict: Decide(request.Method, request.Address, Bearer)))
            .Where(decided => decided.Verdict != EngineUiVerdict.Forbidden)
            .Select(decided => decided.Verdict == EngineUiVerdict.Forward ? decided.Request : $"{decided.Request}, if its body is the routing mode alone")
            .Order(StringComparer.Ordinal);

        string[] reads =
        [
            "/version", "/configs",
            "/proxies", "/proxies/Exit", "/proxies/Exit/delay",
            "/group", "/group/Auto",
            "/providers/proxies", "/providers/proxies/subscription", "/providers/rules",
            "/rules", "/connections", "/traffic", "/memory", "/logs",
        ];
        string[] changes =
        [
            "PUT /proxies/Exit",
            "DELETE /proxies/Exit",
            "PATCH /configs, if its body is the routing mode alone",
            "DELETE /connections",
            "DELETE /connections/3f2a",
            "POST /cache/fakeip/flush",
            "POST /cache/dns/flush",
        ];

        Assert.Equal(
            reads.SelectMany(read => new[] { $"GET {read}", $"HEAD {read}" }).Concat(changes).Order(StringComparer.Ordinal),
            relayed);
    }

    // SECURITY INVARIANT: a change to the engine's running settings is not relayed on the gate's word alone.
    // The gate says that its body decides, and only EngineUiSettingsChange turns that into a relay.
    [Fact]
    public void A_change_to_the_running_settings_is_left_to_its_body_and_only_with_the_secret()
    {
        Assert.Equal(EngineUiVerdict.ForwardIfSettingsChangeIsAllowed, Decide("PATCH", "/configs", Bearer));
        Assert.Equal(EngineUiVerdict.ForwardIfSettingsChangeIsAllowed, Decide("patch", "/configs", Bearer));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("PATCH", "/configs"));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("PATCH", "/configs", "Bearer wrong"));
        Assert.Equal(EngineUiVerdict.Forbidden, Decide("PATCH", "/configs/geo", Bearer));
        Assert.Equal(EngineUiVerdict.Forbidden, Decide("PATCH", "/proxies/Exit", Bearer));
    }

    // SECURITY INVARIANT: these are the controller calls that replace the engine's binary, re-execute it, load
    // configuration, write to its store, make it fetch remote content, or expose its profiler. The right secret
    // does not open them.
    [Theory]
    [InlineData("POST", "/upgrade")]
    [InlineData("POST", "/upgrade/ui")]
    [InlineData("POST", "/upgrade/geo")]
    [InlineData("POST", "/restart")]
    [InlineData("PUT", "/configs")]
    [InlineData("POST", "/configs")]
    [InlineData("PUT", "/configs/geo")]
    [InlineData("POST", "/configs/geo")]
    [InlineData("PUT", "/storage/settings")]
    [InlineData("DELETE", "/storage/settings")]
    [InlineData("PUT", "/providers/proxies/default")]
    [InlineData("PUT", "/providers/rules/ads")]
    [InlineData("GET", "/debug/pprof")]
    [InlineData("PUT", "/debug/gc")]
    [InlineData("PUT", "/proxies")]
    [InlineData("PUT", "/proxies/Exit/extra")]
    [InlineData("POST", "/proxies/Exit")]
    [InlineData("DELETE", "/configs")]
    [InlineData("TRACE", "/version")]
    [InlineData("OPTIONS", "/configs")]
    public void What_could_harm_the_engine_is_never_relayed_even_with_the_secret(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forbidden, Decide(method, path, Bearer));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Bearer wrong")]
    [InlineData("Basic dXNlcjpwYXNz")]
    [InlineData("Bearer ")]
    public void Without_the_secret_of_the_current_grant_nothing_but_the_engine_uis_files_is_served(string? authorization)
    {
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("GET", "/version", authorization));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("PUT", "/proxies/Exit", authorization));

        // A blocked call is refused for the missing secret first; the gate never says what else it would refuse.
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("POST", "/upgrade", authorization));
    }

    [Fact]
    public void A_secret_in_the_query_string_is_accepted_only_for_a_websocket_upgrade()
    {
        Assert.Equal(EngineUiVerdict.Forward, Decide("GET", "/traffic", token: Access.Secret.Value, upgrade: true));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("GET", "/traffic", token: Access.Secret.Value, upgrade: false));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("GET", "/traffic", token: "wrong", upgrade: true));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("PUT", "/proxies/Exit", token: Access.Secret.Value, upgrade: false));
    }

    [Theory]
    [InlineData("GET", "/ui")]
    [InlineData("GET", "/ui/")]
    [InlineData("GET", "/ui/index.html")]
    [InlineData("HEAD", "/ui/assets/app.js")]
    public void The_engine_uis_own_files_need_no_secret(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forward, Decide(method, path));
    }

    [Theory]
    [InlineData("POST", "/ui/index.html")]
    [InlineData("PUT", "/ui/assets/app.js")]
    [InlineData("DELETE", "/ui")]
    public void The_engine_uis_files_can_only_be_read(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forbidden, Decide(method, path, Bearer));
    }

    [Theory]
    [InlineData("/uix")]
    [InlineData("/ui-admin/configs")]
    [InlineData("/UI/index.html")]
    public void Only_the_exact_engine_ui_prefix_is_exempt_from_the_secret(string path)
    {
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("GET", path));
    }

    // SECURITY INVARIANT: a page elsewhere that points its own host name at this machine cannot use the browser
    // to reach the gateway.
    [Theory]
    [InlineData("evil.example")]
    [InlineData("127.0.0.1.evil.example")]
    [InlineData("10.0.1.152")]
    [InlineData("")]
    [InlineData(null)]
    public void A_request_that_is_not_addressed_to_a_loopback_name_is_refused_outright(string? host)
    {
        Assert.Equal(EngineUiVerdict.BadHost, Decide("GET", "/version", Bearer, host: host));
        Assert.Equal(EngineUiVerdict.BadHost, Decide("GET", "/ui/index.html", host: host));
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("LOCALHOST")]
    [InlineData("127.0.0.1")]
    [InlineData("[::1]")]
    public void Loopback_names_are_accepted(string host)
    {
        Assert.Equal(EngineUiVerdict.Forward, Decide("GET", "/version", Bearer, host: host));
    }

    [Fact]
    public void Once_the_grant_has_run_out_its_secret_and_its_files_stop_working_at_that_instant()
    {
        var justBefore = Access.ExpiresAt.AddTicks(-1);

        Assert.Equal(EngineUiVerdict.Forward, Decide("GET", "/version", Bearer, at: justBefore));
        Assert.Equal(EngineUiVerdict.Unauthorized, Decide("GET", "/version", Bearer, at: Access.ExpiresAt));
        Assert.Equal(EngineUiVerdict.Forbidden, Decide("GET", "/ui/index.html", at: Access.ExpiresAt));
    }

    [Fact]
    public void A_grant_has_a_fresh_secret_and_a_bounded_life()
    {
        var other = EngineUiAccess.Grant(Now, null).Value;

        Assert.NotEqual(Access.Secret.Value, other.Secret.Value);
        Assert.Equal(Now.AddMinutes(30), other.ExpiresAt);
        Assert.True(other.Secret.Value.Length >= 43);
        Assert.DoesNotContain(other.Secret.Value, other.Secret.ToString(), StringComparison.Ordinal);
        Assert.True(EngineUiAccess.Grant(Now, TimeSpan.Zero).IsFailure);
        Assert.True(EngineUiAccess.Grant(Now, TimeSpan.FromMinutes(481)).IsFailure);
        Assert.True(EngineUiAccess.Grant(Now, TimeSpan.FromMinutes(480)).IsSuccess);
    }
}
