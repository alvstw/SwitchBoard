using System.Reflection;

namespace SwitchBoard.WebGateway.Tests;

public sealed class GatewayRequestGateTests
{
    private static GatewayVerdict Decide(string method, string path, string? origin = null, string? fetchSite = null, long? length = null, bool chunked = false) =>
        GatewayRequestGate.Decide(method, path, "http", "127.0.0.1:7781", origin, fetchSite, length, chunked);

    [Theory]
    [InlineData("GET", "/health")]
    [InlineData("HEAD", "/health")]
    [InlineData("GET", "/v1/network/engine")]
    [InlineData("PUT", "/v1/network/routing/proxy-groups/Exit/selection")]
    [InlineData("POST", "/v1/network/engine/ui/open")]
    [InlineData("DELETE", "/v1/anything/later")]
    [InlineData("PATCH", "/v1/anything/later")]
    public void The_apis_routes_are_passed_on(string method, string path)
    {
        Assert.Equal(GatewayVerdict.Api, Decide(method, path));
    }

    [Theory]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    [InlineData("CONNECT")]
    [InlineData("PROPFIND")]
    public void Methods_the_api_has_no_use_for_are_not(string method)
    {
        Assert.Equal(GatewayVerdict.MethodNotAllowed, Decide(method, "/v1/network/engine"));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/index.html")]
    [InlineData("/assets/index.js")]
    [InlineData("/v1")]
    [InlineData("/V1/engine")]
    [InlineData("/health/")]
    [InlineData("/scalar")]
    [InlineData("/openapi/v1.json")]
    public void Everything_else_is_at_most_a_file_to_read(string path)
    {
        Assert.Equal(GatewayVerdict.Asset, Decide("GET", path));
        Assert.Equal(GatewayVerdict.MethodNotAllowed, Decide("POST", path));
    }

    [Theory]
    [InlineData("http://127.0.0.1:7781", null, GatewayVerdict.Api)]
    [InlineData("HTTP://127.0.0.1:7781", "same-origin", GatewayVerdict.Api)]
    [InlineData(null, "none", GatewayVerdict.Api)]
    [InlineData(null, null, GatewayVerdict.Api)]
    [InlineData("http://127.0.0.1:7780", null, GatewayVerdict.CrossOrigin)]
    [InlineData("https://127.0.0.1:7781", null, GatewayVerdict.CrossOrigin)]
    [InlineData("http://127.0.0.1:7781.evil.example", null, GatewayVerdict.CrossOrigin)]
    [InlineData("null", null, GatewayVerdict.CrossOrigin)]
    [InlineData("http://127.0.0.1:7781", "cross-site", GatewayVerdict.CrossOrigin)]
    [InlineData(null, "same-site", GatewayVerdict.CrossOrigin)]
    public void Where_a_browser_says_a_call_comes_from_decides_whether_it_passes(string? origin, string? fetchSite, GatewayVerdict expected)
    {
        Assert.Equal(expected, Decide("PUT", "/v1/network/routing/proxy-groups/Exit/selection", origin, fetchSite));
    }

    // Reading the dashboard's own files is not restricted by origin: they are public, and hold no secret.
    [Fact]
    public void The_dashboards_files_may_be_read_from_anywhere()
    {
        Assert.Equal(GatewayVerdict.Asset, Decide("GET", "/assets/index.js", "http://evil.example", "cross-site"));
    }

    [Theory]
    [InlineData(17L, false, GatewayVerdict.Api)]
    [InlineData(65536L, false, GatewayVerdict.Api)]
    [InlineData(65537L, false, GatewayVerdict.BodyRefused)]
    [InlineData(null, true, GatewayVerdict.BodyRefused)]
    public void A_body_must_state_a_length_the_api_could_need(long? length, bool chunked, GatewayVerdict expected)
    {
        Assert.Equal(expected, Decide("PUT", "/v1/network/routing/proxy-groups/Exit/selection", length: length, chunked: chunked));
    }
}

/// <summary>
/// The gateway is a client of the daemon's HTTP API and nothing more. It must not be able to reach the database,
/// the engine, or the message bus even if it wanted to.
/// </summary>
public sealed class WebGatewayBoundaryTests
{
    private static readonly Assembly Gateway = typeof(WebGatewayHost).Assembly;

    private static IEnumerable<string> References => Gateway.GetReferencedAssemblies().Select(reference => reference.Name!);

    [Fact]
    public void The_reference_scan_sees_what_the_gateway_is_known_to_use()
    {
        Assert.Contains("Yarp.ReverseProxy", References);
        Assert.Contains(References, reference => reference.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: nothing of SwitchBoard's runtime is loaded into the process a browser talks to.
    [Theory]
    [InlineData("SwitchBoard")]
    [InlineData("Wolverine")]
    [InlineData("JasperFx")]
    [InlineData("Microsoft.EntityFrameworkCore")]
    [InlineData("Microsoft.Data.Sqlite")]
    [InlineData("FastEndpoints")]
    [InlineData("CSharpFunctionalExtensions")]
    [InlineData("System.Diagnostics.Process")]
    [InlineData("System.Net.Sockets")]
    public void The_gateway_uses_nothing_of(string prefix)
    {
        // Of SwitchBoard's own it uses the one library every program shares about how they reach each other,
        // which is foundation and references nothing: neither the store, nor the bus, nor a module.
        Assert.DoesNotContain(
            References.Where(reference => reference != "SwitchBoard.Transport"),
            reference => reference == prefix || reference.StartsWith(prefix + ".", StringComparison.Ordinal));
    }

    [Fact]
    public void The_one_library_of_switchboards_that_the_gateway_uses_references_nothing_of_switchboards()
    {
        var transport = typeof(SwitchBoard.Transport.ServerPin).Assembly;

        Assert.Contains("SwitchBoard.Transport", References);
        Assert.DoesNotContain(transport.GetReferencedAssemblies(), reference => reference.Name!.StartsWith("SwitchBoard", StringComparison.Ordinal));
    }
}
