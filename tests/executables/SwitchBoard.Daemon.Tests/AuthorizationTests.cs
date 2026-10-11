using System.Net;
using FastEndpoints;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

public sealed class AuthorizationTests(DaemonFactory factory) : IClassFixture<DaemonFactory>
{
    private static HttpRequestMessage Select(string proxy = "seattle") =>
        new(HttpMethod.Put, "/v1/network/routing/proxy-groups/Exit/selection") { Content = Json.Body(new { proxy }) };

    [Fact]
    public async Task An_observe_token_can_read_but_not_control_or_administer()
    {
        using var client = await factory.CreateClientAsync(AccessPermissions.Observe);
        var appliedBefore = factory.Engine.Applied.Count;

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/network/engine")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/network/routing/proxy-groups")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Select())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/v1/platform/audit")).StatusCode);
        Assert.Equal(appliedBefore, factory.Engine.Applied.Count);
    }

    [Fact]
    public async Task A_control_token_can_change_routing_but_gets_nothing_it_was_not_granted()
    {
        using var client = await factory.CreateClientAsync(AccessPermissions.Control);

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/v1/network/engine")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/v1/network/routing/proxy-groups")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/v1/platform/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Select())).StatusCode);
    }

    [Fact]
    public async Task An_administer_token_reads_the_audit_trail_but_cannot_control()
    {
        using var client = await factory.CreateClientAsync(AccessPermissions.Administer);
        var appliedBefore = factory.Engine.Applied.Count;

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/platform/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(Select())).StatusCode);
        Assert.Equal(appliedBefore, factory.Engine.Applied.Count);
    }

    // SECURITY INVARIANT: no endpoint may be reachable on authentication alone. A new endpoint that forgets to
    // demand a permission would be open to every token, including read-only ones; this test fails the build first.
    [Fact]
    public void Every_endpoint_except_health_demands_a_permission()
    {
        var definitions = factory.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .Select(endpoint => endpoint.Metadata.GetMetadata<EndpointDefinition>())
            .OfType<EndpointDefinition>()
            .Distinct()
            .ToList();

        Assert.True(definitions.Count >= 5, "The endpoint definitions were not discovered.");

        var anonymous = definitions.Where(definition => definition.AnonymousVerbs is not null).ToList();
        Assert.Equal(["/health"], anonymous.SelectMany(definition => definition.Routes));

        Assert.All(definitions.Except(anonymous), definition =>
        {
            var route = string.Join(", ", definition.Routes);
            Assert.True(definition.AllowedPermissions is { Count: > 0 }, $"{route} does not demand a permission.");
            Assert.True(
                definition.AllowedPermissions!.All(permission => Enum.TryParse<AccessPermissions>(permission, out _)),
                $"{route} demands a permission that is not an AccessPermissions value.");
        });
    }
}
