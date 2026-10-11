using System.Net;
using System.Net.Http.Headers;
using SwitchBoard.Daemon.Endpoints.Health;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

public sealed class AuthenticationTests(DaemonFactory factory) : IClassFixture<DaemonFactory>
{
    public static TheoryData<string, string> ProtectedRoutes => new()
    {
        { "GET", "/v1/network/engine" },
        { "GET", "/v1/network/routing/proxy-groups" },
        { "PUT", "/v1/network/routing/proxy-groups/Exit/selection" },
        { "GET", "/v1/platform/audit" },
    };

    private static HttpRequestMessage Request(string method, string path) => new(new HttpMethod(method), path)
    {
        Content = method == "PUT" ? Json.Body(new { proxy = "seattle" }) : null,
    };

    [Fact]
    public async Task Health_is_the_one_anonymous_endpoint_and_says_nothing_else()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new HealthResponse(HealthStatus.Healthy), await response.ReadAsync<HealthResponse>());
        Assert.Equal("""{"status":"Healthy"}""", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [MemberData(nameof(ProtectedRoutes))]
    public async Task A_request_without_a_token_is_unauthenticated(string method, string path)
    {
        using var client = factory.CreateClient();

        var response = await client.SendAsync(Request(method, path));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(factory.Engine.Applied);
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("sb_00000000000000000000000000000000_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("sb_0192f0c1a2b37c4d8e5f60718293a4b5_!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData("sb_0192f0c1a2b37c4d8e5f60718293a4b5_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task A_token_that_was_never_issued_is_unauthenticated(string token)
    {
        using var client = factory.CreateClientWithToken(token);

        var response = await client.GetAsync("/v1/network/engine");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_valid_token_is_accepted_only_in_the_authorization_header()
    {
        var issued = await factory.IssueTokenAsync(AccessPermissions.Observe);
        using var client = factory.CreateClient();

        var inQuery = await client.GetAsync($"/v1/network/engine?token={issued.BearerToken}&access_token={issued.BearerToken}");
        using var cookieRequest = new HttpRequestMessage(HttpMethod.Get, "/v1/network/engine");
        cookieRequest.Headers.Add("Cookie", $"token={issued.BearerToken}");
        var inCookie = await client.SendAsync(cookieRequest);
        using var basicRequest = new HttpRequestMessage(HttpMethod.Get, "/v1/network/engine");
        basicRequest.Headers.Authorization = new AuthenticationHeaderValue("Basic", issued.BearerToken);
        var asBasic = await client.SendAsync(basicRequest);
        using var headerClient = factory.CreateClientWithToken(issued.BearerToken);
        var inHeader = await headerClient.GetAsync("/v1/network/engine");

        Assert.Equal(HttpStatusCode.Unauthorized, inQuery.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, inCookie.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, asBasic.StatusCode);
        Assert.Equal(HttpStatusCode.OK, inHeader.StatusCode);
    }

    [Fact]
    public async Task A_revoked_token_stops_working_immediately()
    {
        var issued = await factory.IssueTokenAsync(AccessPermissions.Observe);
        using var client = factory.CreateClientWithToken(issued.BearerToken);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/network/engine")).StatusCode);

        await factory.RevokeTokenAsync(issued.Token.Id);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/v1/network/engine")).StatusCode);
    }

    [Fact]
    public async Task An_expired_token_stops_working()
    {
        var issued = await factory.IssueTokenAsync(AccessPermissions.Observe, TimeSpan.FromHours(1));
        using var client = factory.CreateClientWithToken(issued.BearerToken);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/network/engine")).StatusCode);

        factory.Time.Advance(TimeSpan.FromHours(1));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/v1/network/engine")).StatusCode);
    }

    [Theory]
    [InlineData("/openapi/v1.json")]
    [InlineData("/scalar")]
    [InlineData("/swagger")]
    [InlineData("/v1/does-not-exist")]
    [InlineData("/")]
    public async Task Outside_development_nothing_else_is_served_to_an_anonymous_caller(string path)
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("evil.example")]
    [InlineData("127.0.0.1.evil.example")]
    public async Task A_request_addressed_to_another_host_name_is_refused(string host)
    {
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/v1/network/engine");
        request.Headers.Host = host;

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
}
