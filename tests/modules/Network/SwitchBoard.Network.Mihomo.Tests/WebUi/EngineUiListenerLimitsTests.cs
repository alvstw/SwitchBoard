using Microsoft.AspNetCore.Server.Kestrel.Core;
using SwitchBoard.Network.Mihomo.WebUi;

namespace SwitchBoard.Network.Mihomo.Tests.WebUi;

public sealed class EngineUiListenerLimitsTests
{
    // SECURITY INVARIANT: what arrives at the engine UI's listener is bounded before anything reads it. Left
    // alone, the server takes any number of connections and streams and a hundred headers in a request, and
    // keeps an idle connection two minutes.
    [Fact]
    public void The_engine_uis_listener_is_bounded_in_connections_in_streams_in_headers_and_in_time()
    {
        var limits = new KestrelServerLimits();
        Assert.Null(limits.MaxConcurrentConnections);
        Assert.Null(limits.MaxConcurrentUpgradedConnections);

        EngineUiListenerLimits.Apply(limits);

        Assert.Equal(32, limits.MaxConcurrentConnections);
        Assert.Equal(16, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(16 * 1024, limits.MaxRequestBodySize);
        Assert.Equal(50, limits.MaxRequestHeaderCount);
        Assert.Equal(16 * 1024, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(TimeSpan.FromSeconds(30), limits.KeepAliveTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), limits.RequestHeadersTimeout);
    }

    // The bound on a change of mode is far inside the bound on any body, so the tighter one is the one that decides.
    [Fact]
    public void A_change_to_the_settings_is_bounded_more_tightly_than_any_other_body()
    {
        Assert.True(EngineUiSettingsChange.MaxBodyBytes < EngineUiListenerLimits.MaxRequestBodyBytes);
    }
}
