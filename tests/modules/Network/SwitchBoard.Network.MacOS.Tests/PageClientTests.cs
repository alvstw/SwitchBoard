using System.Net;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// What the client probes send with. How it behaves is tested where the probes are, against stand-ins; this
/// holds the settings that show in no request, because nothing is there to show.
/// </summary>
public sealed class PageClientTests
{
    public static TheoryData<string, IWebProxy?> Ways => new()
    {
        { "with no proxy", null },
        { "through a proxy", new WebProxy(ClientProxyProbe.EngineProxy(1080)) },
    };

    [Theory]
    [MemberData(nameof(Ways))]
    public void A_request_follows_no_redirect_keeps_no_connection_and_carries_no_cookie_credential_or_trace(string way, IWebProxy? proxy)
    {
        using var handler = PageClient.CreateHandler(proxy);

        Assert.False(handler.AllowAutoRedirect, way);
        Assert.False(handler.UseCookies, way);
        Assert.Equal(TimeSpan.Zero, handler.PooledConnectionLifetime);
        Assert.Null(handler.Credentials);
        Assert.Null(handler.DefaultProxyCredentials);
        Assert.False(handler.PreAuthenticate, way);
        Assert.Null(handler.ActivityHeadersPropagator);
        Assert.Null(proxy?.Credentials);
    }

    [Fact]
    public void Only_the_proxy_that_is_named_is_used_and_none_when_none_is()
    {
        var named = new WebProxy(ClientProxyProbe.EngineProxy(1080));
        using var through = PageClient.CreateHandler(named);
        using var direct = PageClient.CreateHandler(proxy: null);

        Assert.True(through.UseProxy);
        Assert.Same(named, through.Proxy);
        Assert.False(direct.UseProxy);
        Assert.Null(direct.Proxy);
    }
}
