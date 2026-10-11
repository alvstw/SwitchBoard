using System.Net;
using System.Text.Json;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Mihomo.Tests;

public sealed class MihomoApiClientTests
{
    private static ProxyName Name(string value) => ProxyName.Create(value).Value;

    private static readonly SelectionChange Change = new(Name("Exit"), Name("tokyo"), Name("seattle"));

    [Fact]
    public async Task A_selection_is_sent_as_one_put_to_the_group()
    {
        var handler = StubHandler.Status(HttpStatusCode.NoContent);

        var applied = await new MihomoProxyGroupRepository(handler.CreateClient()).ApplyAsync(Change, CancellationToken.None);

        Assert.True(applied.IsSuccess);
        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Put, request.Method);
        Assert.Equal("http://127.0.0.1:9090/proxies/Exit", request.Target);
        Assert.Equal("""{"name":"seattle"}""", request.Body);
    }

    // SECURITY INVARIANT: a name can never address another controller route.
    [Theory]
    [InlineData("US West", "http://127.0.0.1:9090/proxies/US%20West")]
    [InlineData("a/b", "http://127.0.0.1:9090/proxies/a%2Fb")]
    [InlineData("../configs", "http://127.0.0.1:9090/proxies/..%2Fconfigs")]
    [InlineData("x?force=true", "http://127.0.0.1:9090/proxies/x%3Fforce%3Dtrue")]
    [InlineData("x#frag", "http://127.0.0.1:9090/proxies/x%23frag")]
    public async Task A_group_name_can_never_address_another_controller_route(string group, string expectedTarget)
    {
        var handler = StubHandler.Status(HttpStatusCode.NoContent);
        var change = new SelectionChange(Name(group), null, Name("seattle"));

        await new MihomoProxyGroupRepository(handler.CreateClient()).ApplyAsync(change, CancellationToken.None);

        Assert.Equal(expectedTarget, Assert.Single(handler.Requests).Target);
    }

    [Fact]
    public async Task A_member_name_is_carried_as_json_data()
    {
        // A name that tries to close the JSON string and add a second property.
        const string hostile = "a\"},\"path\":\"/etc";
        var handler = StubHandler.Status(HttpStatusCode.NoContent);
        var change = new SelectionChange(Name("Exit"), null, Name(hostile));

        await new MihomoProxyGroupRepository(handler.CreateClient()).ApplyAsync(change, CancellationToken.None);

        using var body = JsonDocument.Parse(Assert.Single(handler.Requests).Body!);
        var property = Assert.Single(body.RootElement.EnumerateObject());
        Assert.Equal("name", property.Name);
        Assert.Equal(hostile, property.Value.GetString());
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task A_selection_the_engine_refuses_is_a_business_refusal(HttpStatusCode status)
    {
        var repository = new MihomoProxyGroupRepository(StubHandler.Json(status, """{"message":"Must be a Selector"}""").CreateClient());

        var applied = await repository.ApplyAsync(Change, CancellationToken.None);

        Assert.Equal(new ProxySelectionRefusedError(Name("Exit"), Name("seattle")), applied.Error);
        Assert.IsAssignableFrom<BusinessRuleError>(applied.Error);
    }

    // SECURITY INVARIANT: raw engine error text is never returned.
    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task A_controller_that_will_not_serve_the_request_is_unavailable_without_its_own_error_text(HttpStatusCode status)
    {
        var handler = StubHandler.Json(status, """{"message":"open /var/root/.config/mihomo/config.yaml: permission denied"}""");

        var read = await handler.CreateGateway().GetStatusAsync(CancellationToken.None);
        var written = await new MihomoProxyGroupRepository(handler.CreateClient()).ApplyAsync(Change, CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(read.Error);
        Assert.IsType<EngineUnavailableError>(written.Error);
        Assert.DoesNotContain("/var/root", read.Error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("/var/root", written.Error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unreachable_controller_is_a_failure_not_an_exception()
    {
        var unreachable = StubHandler.Throws(new HttpRequestException("Connection refused"));
        var client = unreachable.CreateClient();

        var read = await unreachable.CreateGateway().GetStatusAsync(CancellationToken.None);
        var listed = await new MihomoProxyGroupRepository(client).GetListAsync(CancellationToken.None);
        var written = await new MihomoProxyGroupRepository(client).ApplyAsync(Change, CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(read.Error);
        Assert.IsType<EngineUnavailableError>(listed.Error);
        Assert.IsType<EngineUnavailableError>(written.Error);
    }

    [Fact]
    public async Task A_controller_that_times_out_is_unavailable_but_a_cancelled_caller_is_just_cancelled()
    {
        var timedOut = StubHandler.Throws(new TaskCanceledException("timeout")).CreateGateway();
        Assert.IsType<EngineUnavailableError>((await timedOut.GetStatusAsync(CancellationToken.None)).Error);

        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var cancelled = StubHandler.Throws(new TaskCanceledException("cancelled")).CreateGateway();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled.GetStatusAsync(cancellation.Token));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("""{"proxies": "wrong shape"}""")]
    public async Task A_response_that_cannot_be_read_is_unavailable(string body)
    {
        var repository = new MihomoProxyGroupRepository(StubHandler.Json(HttpStatusCode.OK, body).CreateClient());

        Assert.IsType<EngineUnavailableError>((await repository.GetListAsync(CancellationToken.None)).Error);
    }

    [Fact]
    public async Task Getting_a_group_reads_the_engines_listing_and_matches_its_name_exactly()
    {
        var handler = StubHandler.Json(
            HttpStatusCode.OK,
            """{ "proxies": { "Exit": { "type": "Selector", "now": "tokyo", "all": ["tokyo", "seattle"] } } }""");
        var repository = new MihomoProxyGroupRepository(handler.CreateClient());

        var found = await repository.GetAsync(Name("Exit"), CancellationToken.None);
        var missing = await repository.GetAsync(Name("exit"), CancellationToken.None);

        Assert.Equal("tokyo", found.Value.Selected!.Value);
        Assert.Equal(new NotFoundError("Proxy group", "exit"), missing.Error);
        Assert.All(handler.Requests, request => Assert.Equal((HttpMethod.Get, "http://127.0.0.1:9090/proxies"), (request.Method, request.Target)));
    }
}
