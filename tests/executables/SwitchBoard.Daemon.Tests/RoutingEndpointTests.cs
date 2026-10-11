using System.Net;
using Microsoft.AspNetCore.Mvc;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Daemon.Endpoints.Network.Routing;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

public sealed class RoutingEndpointTests : IDisposable
{
    private const AccessPermissions All = AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;

    // A factory per test: these tests change the fake engine's state.
    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    private static HttpContent Proxy(string proxy) => Json.Body(new { proxy });

    [Fact]
    public async Task Engine_status_is_returned_with_readable_enum_names()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync("/v1/network/engine");

        var status = await response.ReadAsync<EngineStatusDto>();
        Assert.Equal("1.19.31", status.Version);
        Assert.Equal(RoutingMode.Rule, status.Mode);
        Assert.Equal(new TunnelStatusDto(true, "utun8", "gVisor"), status.Tunnel);
        Assert.Contains("\"mode\":\"Rule\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Proxy_groups_are_listed_with_their_selection()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var list = await (await client.GetAsync("/v1/network/routing/proxy-groups")).ReadAsync<ListProxyGroupsResponse>();

        Assert.Equal(["Exit", "Auto"], list.Groups.Select(group => group.Name));
        Assert.Equal("tokyo", list.Groups[0].Selected);
        Assert.Equal(ProxyGroupKind.Fallback, list.Groups[1].Kind);
        Assert.False(list.Groups[1].AcceptsManualSelection);
    }

    [Fact]
    public async Task Selecting_a_member_changes_the_engine_and_leaves_an_audit_entry_naming_the_token()
    {
        var issued = await _factory.IssueTokenAsync(All);
        using var client = _factory.CreateClientWithToken(issued.BearerToken);

        var response = await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Proxy("seattle"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("seattle", (await response.ReadAsync<ProxyGroupDto>()).Selected);
        Assert.Equal("seattle", Assert.Single(_factory.Engine.Applied).Current.Value);

        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        var entry = audit.Entries[0];
        Assert.Equal(ControlActionKind.SelectProxy, entry.Action);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Equal(ActorKind.AccessToken, entry.Actor.Kind);
        Assert.Equal(issued.Token.Id, entry.Actor.TokenId);
        Assert.Equal("Exit", entry.Target);
        Assert.Equal("tokyo", entry.PreviousValue);
        Assert.Equal("seattle", entry.RequestedValue);
    }

    [Theory]
    [InlineData("Exit", "paris", HttpStatusCode.Conflict)]
    [InlineData("Auto", "seattle", HttpStatusCode.Conflict)]
    [InlineData("Missing", "seattle", HttpStatusCode.NotFound)]
    public async Task A_selection_the_model_refuses_is_a_problem_response_and_is_audited(
        string group,
        string proxy,
        HttpStatusCode expected)
    {
        using var client = await _factory.CreateClientAsync(All);

        var response = await client.PutAsync($"/v1/network/routing/proxy-groups/{group}/selection", Proxy(proxy));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.ReadAsync<ProblemDetails>();
        Assert.Equal((int)expected, problem.Status);
        Assert.False(string.IsNullOrWhiteSpace(problem.Detail));
        Assert.Empty(_factory.Engine.Applied);

        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(ControlOutcome.Rejected, audit.Entries[0].Outcome);
        Assert.Equal(group, audit.Entries[0].Target);
    }

    // SECURITY INVARIANT: what a request's body says is taken from the body alone, and the group is the one in
    // the route. A member or a group in the address replaces neither.
    [Fact]
    public async Task A_member_or_a_group_in_the_address_is_not_the_one_that_is_selected()
    {
        using var client = await _factory.CreateClientAsync(All);

        var response = await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection?proxy=DIRECT&groupName=Auto&GroupName=Auto", Proxy("seattle"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var group = await response.ReadAsync<ProxyGroupDto>();
        Assert.Equal(("Exit", "seattle"), (group.Name, group.Selected));
        Assert.Equal("seattle", Assert.Single(_factory.Engine.Applied).Current.Value);

        using var empty = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection?proxy=DIRECT", empty)).StatusCode);
        Assert.Single(_factory.Engine.Applied);
    }

    [Theory]
    [InlineData("""{"proxy":"tokyo","proxy":"seattle"}""")]
    [InlineData("""{"proxy":""}""")]
    [InlineData("""{}""")]
    [InlineData("""{"proxy":null}""")]
    public async Task A_selection_without_a_member_is_a_validation_error(string body)
    {
        using var client = await _factory.CreateClientAsync(All);
        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");

        var response = await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_factory.Engine.Applied);
    }

    [Fact]
    public async Task A_group_name_with_spaces_or_symbols_reaches_the_model_intact()
    {
        using var client = await _factory.CreateClientAsync(All);

        var response = await client.PutAsync("/v1/network/routing/proxy-groups/US%20West%20%F0%9F%87%BA%F0%9F%87%B8/selection", Proxy("x"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal("US West 🇺🇸", audit.Entries[0].Target);
    }

    // Known limit, pinned here so a change in routing behaviour is noticed: an encoded slash in a route value is
    // not decoded, so a group whose name contains '/' is looked up under its encoded name and not found.
    [Theory]
    [InlineData("/v1/network/routing/proxy-groups/a%2Fb/selection", "a%2Fb")]
    [InlineData("/v1/network/routing/proxy-groups/..%2F..%2Fconfigs/selection", "..%2F..%2Fconfigs")]
    public async Task An_encoded_slash_in_a_group_name_never_becomes_a_path_separator(string path, string recordedTarget)
    {
        using var client = await _factory.CreateClientAsync(All);

        var response = await client.PutAsync(path, Proxy("seattle"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(_factory.Engine.Applied);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(recordedTarget, audit.Entries[0].Target);
    }

    [Fact]
    public async Task An_unavailable_engine_is_reported_as_such_without_internal_detail()
    {
        using var client = await _factory.CreateClientAsync(All);
        _factory.Engine.Unavailable = true;

        var read = await client.GetAsync("/v1/network/engine");
        var write = await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Proxy("seattle"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, read.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, write.StatusCode);
        var body = await read.Content.ReadAsStringAsync();
        Assert.Contains("The engine's controller could not be reached.", body, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Exception", body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("501")]
    [InlineData("-1")]
    public async Task The_audit_page_size_is_bounded(string limit)
    {
        using var client = await _factory.CreateClientAsync(All);

        var response = await client.GetAsync($"/v1/platform/audit?limit={limit}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task The_audit_trail_is_newest_first_and_honours_the_limit()
    {
        using var client = await _factory.CreateClientAsync(All);
        foreach (var proxy in new[] { "seattle", "DIRECT", "tokyo" })
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            await client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Proxy(proxy));
        }

        var audit = await (await client.GetAsync("/v1/platform/audit?limit=2")).ReadAsync<ListControlAuditResponse>();

        Assert.Equal(["tokyo", "DIRECT"], audit.Entries.Select(entry => entry.RequestedValue));
    }

    [Fact]
    public void The_database_lives_in_an_owner_only_directory()
    {
        using var client = _factory.CreateClient();
        const UnixFileMode ownerOnlyDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Assert.Equal(ownerOnlyDirectory, File.GetUnixFileMode(_factory.DataDirectory));
        Assert.Equal(
            UnixFileMode.UserRead | UnixFileMode.UserWrite,
            File.GetUnixFileMode(_factory.DatabasePath));
    }
}
