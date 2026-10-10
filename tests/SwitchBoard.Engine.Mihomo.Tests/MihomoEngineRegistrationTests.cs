using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Domain.Engine;

namespace SwitchBoard.Engine.Mihomo.Tests;

public sealed class MihomoEngineRegistrationTests
{
    private static ServiceProvider Build(params (string Key, string? Value)[] settings)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings.ToDictionary(setting => setting.Key, setting => setting.Value))
            .Build();

        return new ServiceCollection()
            .AddSingleton<IConfiguration>(configuration)
            .AddLogging()
            .AddMihomoEngine()
            .BuildServiceProvider();
    }

    [Theory]
    [InlineData("http://192.168.1.10:9090")]
    [InlineData("https://127.0.0.1:9090")]
    [InlineData("http://example.com:9090")]
    public void A_controller_that_is_not_local_fails_option_validation(string controller)
    {
        using var provider = Build(("Mihomo:Controller", controller));

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<MihomoOptions>>().Value);
    }

    [Theory]
    [InlineData("http://192.168.1.10:9090")]
    [InlineData("unix:/tmp/mihomo.sock")]
    [InlineData("not an address")]
    public void A_watched_address_that_is_not_loopback_tcp_fails_option_validation(string watched)
    {
        using var provider = Build(("Mihomo:WatchedTcpControllers:0", watched));

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<MihomoOptions>>().Value);
    }

    [Fact]
    public void With_no_address_named_the_conventional_controller_port_is_watched()
    {
        using var provider = Build();

        Assert.Equal([MihomoOptions.ConventionalTcpController], provider.GetRequiredService<IOptions<MihomoOptions>>().Value.WatchedTcpControllers);
    }

    // What an installation names is what is watched, and nothing else. A default left in the list beside it
    // would let an address nobody asked about decide whether the controller is reported as exposed.
    [Fact]
    public void The_addresses_that_are_named_replace_the_conventional_one()
    {
        using var provider = Build(("Mihomo:WatchedTcpControllers:0", "http://127.0.0.1:9097"), ("Mihomo:WatchedTcpControllers:1", "http://127.0.0.1:9098"));

        Assert.Equal(["http://127.0.0.1:9097", "http://127.0.0.1:9098"], provider.GetRequiredService<IOptions<MihomoOptions>>().Value.WatchedTcpControllers);
    }

    [Fact]
    public void The_default_controller_is_loopback_and_resolves()
    {
        using var provider = Build();
        using var scope = provider.CreateScope();

        Assert.Equal("http://127.0.0.1:9090", provider.GetRequiredService<IOptions<MihomoOptions>>().Value.Controller);
        Assert.NotNull(scope.ServiceProvider.GetRequiredService<IEngineGateway>());
    }

    [Theory]
    [InlineData("http://127.0.0.1:9090")]
    [InlineData("unix:/tmp/switchboard-test/mihomo.sock")]
    public void Controller_traffic_never_uses_a_proxy_redirects_or_cookies(string controller)
    {
        Assert.True(MihomoControllerAddress.TryParse(controller, out var address, out _));

        using var handler = MihomoServiceCollectionExtensions.CreateHandler(address);

        Assert.False(handler.UseProxy);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Equal(address.UnixSocketPath is not null, handler.ConnectCallback is not null);
    }
}
