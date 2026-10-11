using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// Drives the adapter, composed exactly as a host composes it, against a real Unix domain socket. This is the
/// transport the engine's controller moves to once its TCP listener is switched off.
/// </summary>
public sealed class UnixSocketControllerTests : IAsyncLifetime
{
    // Kept short on purpose: a Unix socket path is limited to about a hundred bytes on macOS.
    private readonly string _directory = Path.Combine("/tmp", "sb-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly CancellationTokenSource _stop = new();
    private readonly List<string> _requests = [];
    private Socket? _listener;
    private Task? _serving;

    private string SocketPath => Path.Combine(_directory, "mihomo.sock");

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_directory);
        _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        _listener.Bind(new UnixDomainSocketEndPoint(SocketPath));
        _listener.Listen();
        _serving = ServeAsync(_listener, _stop.Token);
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener?.Dispose();
        if (_serving is not null)
        {
            await _serving;
        }

        _stop.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private ServiceProvider BuildProvider(string? secret)
    {
        var settings = new Dictionary<string, string?> { ["Mihomo:Controller"] = "unix:" + SocketPath, ["Mihomo:Secret"] = secret };
        return new ServiceCollection()
            .AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(settings).Build())
            .AddLogging()
            .AddMihomoEngine()
            .BuildServiceProvider();
    }

    [Fact]
    public async Task Status_and_groups_are_read_over_the_socket_with_the_configured_secret()
    {
        await using var provider = BuildProvider("controller-secret");
        await using var scope = provider.CreateAsyncScope();

        var status = await scope.ServiceProvider.GetRequiredService<IEngineGateway>().GetStatusAsync(CancellationToken.None);
        var groups = await scope.ServiceProvider.GetRequiredService<IProxyGroupRepository>().GetListAsync(CancellationToken.None);

        Assert.Equal("1.19.31", status.Value.Version);
        Assert.Equal(RoutingMode.Rule, status.Value.Mode);
        Assert.Equal("Exit", Assert.Single(groups.Value).Name.Value);

        string[] requestLines = [.. _requests.Select(request => request.Split("\r\n")[0])];
        Assert.Equal(["GET /version HTTP/1.1", "GET /configs HTTP/1.1", "GET /proxies HTTP/1.1"], requestLines);
        Assert.All(_requests, request => Assert.Contains("Authorization: Bearer controller-secret", request, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_selection_is_applied_over_the_socket_and_no_secret_is_sent_when_none_is_configured()
    {
        await using var provider = BuildProvider(secret: null);
        await using var scope = provider.CreateAsyncScope();
        var change = new SelectionChange(ProxyName.Create("Exit").Value, ProxyName.Create("tokyo").Value, ProxyName.Create("seattle").Value);

        var applied = await scope.ServiceProvider.GetRequiredService<IProxyGroupRepository>().ApplyAsync(change, CancellationToken.None);

        Assert.True(applied.IsSuccess);
        var request = Assert.Single(_requests);
        Assert.StartsWith("PUT /proxies/Exit HTTP/1.1", request, StringComparison.Ordinal);
        Assert.EndsWith("""{"name":"seattle"}""", request, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", request, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_socket_nobody_listens_on_is_an_unavailable_engine()
    {
        var settings = new Dictionary<string, string?> { ["Mihomo:Controller"] = "unix:" + Path.Combine(_directory, "absent.sock") };
        await using var provider = new ServiceCollection()
            .AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(settings).Build())
            .AddLogging()
            .AddMihomoEngine()
            .BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        var status = await scope.ServiceProvider.GetRequiredService<IEngineGateway>().GetStatusAsync(CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(status.Error);
    }

    /// <summary>A minimal HTTP/1.1 responder: one request per connection, answered from the canned controller state.</summary>
    private async Task ServeAsync(Socket listener, CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                using var connection = await listener.AcceptAsync(cancellationToken);
                var request = await ReadRequestAsync(connection, cancellationToken);
                lock (_requests)
                {
                    _requests.Add(request);
                }

                var (status, body) = request.Split(' ', 3) switch
                {
                    ["GET", "/version", ..] => ("200 OK", """{"meta":true,"version":"1.19.31"}"""),
                    ["GET", "/configs", ..] => ("200 OK", """{"mode":"rule","mixed-port":7890,"allow-lan":true,"tun":{"enable":true,"device":"utun8","stack":"gVisor"}}"""),
                    ["GET", "/proxies", ..] => ("200 OK", """{"proxies":{"Exit":{"type":"Selector","now":"tokyo","all":["tokyo","seattle"]}}}"""),
                    ["PUT", "/proxies/Exit", ..] => ("204 No Content", string.Empty),
                    _ => ("404 Not Found", string.Empty),
                };

                var response = $"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\nConnection: close\r\n\r\n{body}";
                await connection.SendAsync(Encoding.UTF8.GetBytes(response), cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private static async Task<string> ReadRequestAsync(Socket connection, CancellationToken cancellationToken)
    {
        var buffer = new byte[8192];
        var received = new StringBuilder();
        while (true)
        {
            var count = await connection.ReceiveAsync(buffer, cancellationToken);
            if (count == 0)
            {
                break;
            }

            received.Append(Encoding.UTF8.GetString(buffer, 0, count));
            var text = received.ToString();
            var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (headerEnd < 0)
            {
                continue;
            }

            // Wait for the whole body when the request declares one.
            var declared = text.Split("\r\n").FirstOrDefault(line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
            var bodyLength = declared is null ? 0 : int.Parse(declared.Split(':')[1], System.Globalization.CultureInfo.InvariantCulture);
            if (Encoding.UTF8.GetByteCount(text[(headerEnd + 4)..]) >= bodyLength)
            {
                break;
            }
        }

        return received.ToString();
    }
}
