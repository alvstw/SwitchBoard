using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Serilog.Core;
using Serilog.Events;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// What the API's listener takes at once and how long it waits: read from the server the daemon really
/// configures, in the environment it ships in.
/// </summary>
public sealed class ApiListenerLimitTests(DaemonFactory factory) : IClassFixture<DaemonFactory>
{
    // SECURITY INVARIANT: what arrives at the API is bounded before anything reads it. Left alone, the server
    // takes any number of connections and a hundred headers in a request, and keeps an idle one two minutes.
    [Fact]
    public void The_apis_listener_is_bounded_in_connections_in_headers_and_in_time()
    {
        var limits = factory.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;

        Assert.Equal(64, limits.MaxConcurrentConnections);
        Assert.Equal(0, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(64 * 1024, limits.MaxRequestBodySize);
        Assert.Equal(50, limits.MaxRequestHeaderCount);
        Assert.Equal(8 * 1024, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(TimeSpan.FromSeconds(30), limits.KeepAliveTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), limits.RequestHeadersTimeout);
    }

    [Fact]
    public void The_bounds_are_the_ones_the_daemon_names()
    {
        var limits = new KestrelServerLimits();

        ApiListenerLimits.Apply(limits);

        Assert.Equal(ApiListenerLimits.MaxConcurrentConnections, limits.MaxConcurrentConnections);
        Assert.Equal(ApiListenerLimits.MaxConcurrentUpgradedConnections, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(ApiListenerLimits.MaxRequestBodyBytes, limits.MaxRequestBodySize);
        Assert.Equal(ApiListenerLimits.MaxRequestHeaderCount, limits.MaxRequestHeaderCount);
        Assert.Equal(ApiListenerLimits.MaxRequestHeadersTotalBytes, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(ApiListenerLimits.KeepAliveTimeout, limits.KeepAliveTimeout);
        Assert.Equal(ApiListenerLimits.RequestHeadersTimeout, limits.RequestHeadersTimeout);
    }

    // The bounds are the daemon's own. Nothing in its settings, a file or the environment, widens one.
    [Fact]
    public void No_setting_widens_a_bound()
    {
        using var asked = new DaemonFactory
        {
            Settings =
            {
                ["Kestrel:Limits:MaxConcurrentConnections"] = "100000",
                ["Kestrel:Limits:MaxConcurrentUpgradedConnections"] = "100000",
                ["Kestrel:Limits:MaxRequestBodySize"] = "1073741824",
                ["Kestrel:Limits:MaxRequestHeaderCount"] = "10000",
                ["Kestrel:Limits:MaxRequestHeadersTotalSize"] = "10485760",
                ["Kestrel:Limits:KeepAliveTimeout"] = "1.00:00:00",
                ["Kestrel:Limits:RequestHeadersTimeout"] = "1.00:00:00",
            },
        };

        var limits = asked.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;

        Assert.Equal(64, limits.MaxConcurrentConnections);
        Assert.Equal(0, limits.MaxConcurrentUpgradedConnections);
        Assert.Equal(64 * 1024, limits.MaxRequestBodySize);
        Assert.Equal(50, limits.MaxRequestHeaderCount);
        Assert.Equal(8 * 1024, limits.MaxRequestHeadersTotalSize);
        Assert.Equal(TimeSpan.FromSeconds(30), limits.KeepAliveTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), limits.RequestHeadersTimeout);
    }
}

/// <summary>
/// What a connection that is turned away costs the daemon's log. The listener that is filled here is the engine
/// UI's, because it is a real one; the API's is the same server with the same log.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed class TurnedAwayConnectionLogTests : IAsyncLifetime
{
    private const int Bound = 32;
    private const int TurnedAway = 40;

    private readonly int _port = FreePort();
    private readonly LogCapture _log = new();
    private FakeController _engine = null!;
    private DaemonFactory _factory = null!;

    public async Task InitializeAsync()
    {
        _engine = await FakeController.StartAsync();
        _factory = new DaemonFactory
        {
            Settings =
            {
                ["EngineUi:Enabled"] = "true",
                ["EngineUi:Port"] = _port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["Mihomo:Controller"] = "unix:" + _engine.SocketPath,
            },
        };
        _factory.Watchers.Add(services => services.AddSingleton<ILogEventSink>(_log));
    }

    public async Task DisposeAsync()
    {
        await _factory.DisposeAsync();
        await _engine.DisposeAsync();
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    // SECURITY INVARIANT: a connection that is turned away writes no line of its own. The server's own warning
    // for each is held back; they are counted and said once.
    [Fact]
    public async Task However_many_connections_are_turned_away_none_writes_a_line_and_the_interval_is_said_once()
    {
        using var api = await _factory.CreateClientAsync(AccessPermissions.Administer);
        Assert.Equal(HttpStatusCode.OK, (await api.PostAsync("/v1/network/engine/ui/open", Json.Body(new { }))).StatusCode);

        var held = new List<TcpClient>();
        try
        {
            // Fill the listener. A connection holds its place once the server has taken it, which a moment shows.
            for (var connection = 0; connection < Bound; connection++)
            {
                var client = new TcpClient();
                held.Add(client);
                await client.ConnectAsync(IPAddress.Loopback, _port);
            }

            await WaitUntilFullAsync();
            var before = _log.Lines.Count;

            for (var connection = 0; connection < TurnedAway; connection++)
            {
                Assert.True(await IsClosedAtOnceAsync(), "A connection past the bound was taken.");
            }

            Assert.DoesNotContain(_log.Lines.Skip(before), line => line.Source.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));
            Assert.DoesNotContain(_log.Lines.Skip(before), line => line.Source == typeof(RefusalLog).FullName);

            _factory.Time.Advance(RefusalLog.Interval);
            var said = new List<LoggedLine>();
            for (var attempt = 0; attempt < 200 && said.Count == 0; attempt++)
            {
                await Task.Delay(25);
                _factory.Time.Advance(TimeSpan.Zero);
                said = [.. _log.Lines.Skip(before).Where(line => line.Source == typeof(RefusalLog).FullName)];
            }

            // The connections that found the listener full while it was being filled are in the count too.
            var line = Assert.Single(said);
            Assert.Equal(LogEventLevel.Warning, line.Level);
            Assert.Matches(@"^Connections turned away in 60 s, because a listener had as many open as it takes: \d+\.$", line.Text);
            Assert.True(Counted(line) >= TurnedAway, line.Text);
            Assert.DoesNotContain(_log.Lines.Skip(before), written => written.Source.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal));
        }
        finally
        {
            held.ForEach(client => client.Dispose());
        }
    }

    private static int Counted(LoggedLine line) =>
        int.Parse(line.Text[(line.Text.LastIndexOf(' ') + 1)..^1], System.Globalization.CultureInfo.InvariantCulture);

    private async Task<bool> IsClosedAtOnceAsync()
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, _port);
        try
        {
            return await client.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(2)) == 0;
        }
        catch (IOException)
        {
            return true;
        }
        catch (TimeoutException)
        {
            // It was taken: the server is waiting for a request on it.
            return false;
        }
    }

    private async Task WaitUntilFullAsync()
    {
        for (var attempt = 0; attempt < 200; attempt++)
        {
            if (await IsClosedAtOnceAsync())
            {
                return;
            }

            await Task.Delay(25);
        }

        Assert.Fail("The listener never filled.");
    }
}
