using SwitchBoard.Domain.Engine;
using SwitchBoard.Engine.Mihomo.WebUi;

namespace SwitchBoard.Daemon.Tests;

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

    [Theory]
    [InlineData("GET", "/version")]
    [InlineData("GET", "/proxies")]
    [InlineData("GET", "/proxies/Exit/delay")]
    [InlineData("GET", "/group/Auto/delay")]
    [InlineData("GET", "/connections")]
    [InlineData("HEAD", "/configs")]
    [InlineData("PUT", "/proxies/Exit")]
    [InlineData("PUT", "/proxies/US%20West")]
    [InlineData("DELETE", "/proxies/Auto")]
    [InlineData("PATCH", "/configs")]
    [InlineData("DELETE", "/connections")]
    [InlineData("DELETE", "/connections/3f2a")]
    [InlineData("POST", "/cache/fakeip/flush")]
    [InlineData("POST", "/cache/dns/flush")]
    public void What_the_engine_ui_needs_is_relayed_when_the_secret_is_presented(string method, string path)
    {
        Assert.Equal(EngineUiVerdict.Forward, Decide(method, path, Bearer));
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
