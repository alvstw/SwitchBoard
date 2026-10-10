using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;

namespace SwitchBoard.Installer.Engine;

public enum ControllerAnswer
{
    /// <summary>Nothing answered as an engine controller.</summary>
    None,

    /// <summary>A controller answered and wanted a secret.</summary>
    DemandsSecret,

    /// <summary>A controller answered without being given a secret.</summary>
    Open,
}

/// <summary>The few questions the installer asks an engine's controller: what it reports, and whether it answers at all.</summary>
public interface IEngineController
{
    /// <summary>Reads what the engine reports about itself over a loopback TCP controller.</summary>
    Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken);

    /// <summary>Reads what the engine reports about itself over its Unix socket.</summary>
    Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken);

    /// <summary>Asks a loopback TCP address for the engine's version, without any secret, as any local process could.</summary>
    Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken);

    /// <summary>Whether SwitchBoard's own daemon answers its health check.</summary>
    Task<bool> DaemonIsHealthyAsync(int port, CancellationToken cancellationToken);

    /// <summary>Whether the web gateway serves the dashboard and reaches the daemon through its own port.</summary>
    Task<bool> DashboardIsServedAsync(int port, CancellationToken cancellationToken);

    /// <summary>Whether something on this machine accepts a connection on a loopback port.</summary>
    Task<bool> AcceptsConnectionsAsync(int port, CancellationToken cancellationToken);
}

public sealed class HttpEngineController : IEngineController
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(3);

    public Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken) =>
        ToBaseUri(address) is { } controller
            ? ReadJsonAsync(CreateClient(null), new Uri(controller, "configs"), secret, cancellationToken)
            : Task.FromResult<JsonElement?>(null);

    public Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken) =>
        ReadJsonAsync(CreateClient(socketPath), new Uri("http://engine.invalid/configs"), secret: null, cancellationToken);

    public async Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken)
    {
        // An address without a readable port is never adopted, so there is always somewhere to ask.
        if (ToBaseUri(address) is not { } controller)
        {
            throw new ArgumentException($"'{address}' is not a controller address.", nameof(address));
        }

        try
        {
            using var client = CreateClient(null);
            using var response = await client.GetAsync(new Uri(controller, "version"), cancellationToken);
            return response.StatusCode switch
            {
                HttpStatusCode.OK => ControllerAnswer.Open,
                HttpStatusCode.Unauthorized => ControllerAnswer.DemandsSecret,
                _ => ControllerAnswer.None,
            };
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            return ControllerAnswer.None;
        }
    }

    public async Task<bool> DaemonIsHealthyAsync(int port, CancellationToken cancellationToken)
    {
        try
        {
            using var client = CreateClient(null);
            using var response = await client.GetAsync(new Uri($"http://127.0.0.1:{port}/health"), cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    public async Task<bool> DashboardIsServedAsync(int port, CancellationToken cancellationToken)
    {
        try
        {
            using var client = CreateClient(null);
            using var page = await client.GetAsync(new Uri($"http://127.0.0.1:{port}/"), cancellationToken);
            using var health = await client.GetAsync(new Uri($"http://127.0.0.1:{port}/health"), cancellationToken);

            // The page comes from the gateway itself; the health check comes from the daemon, through it.
            return page.IsSuccessStatusCode && page.Content.Headers.ContentType?.MediaType == "text/html" && health.IsSuccessStatusCode;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    /// <summary>The port of a controller address as a configuration writes it; null when it has none that can be read.</summary>
    public static int? PortOf(string address)
    {
        var text = address[(address.LastIndexOf(':') + 1)..];
        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535 ? port : null;
    }

    /// <summary>
    /// Turns a controller address as a configuration writes it into the address to ask on this machine: the one
    /// interface it names, or loopback when it names every interface or none.
    /// </summary>
    public static Uri? ToBaseUri(string address)
    {
        if (PortOf(address) is not { } port)
        {
            return null;
        }

        var host = address[..address.LastIndexOf(':')].Trim('[', ']');
        return IPAddress.TryParse(host, out var named) && !named.Equals(IPAddress.Any) && !named.Equals(IPAddress.IPv6Any)
            ? new UriBuilder(Uri.UriSchemeHttp, named.ToString(), port).Uri
            : new Uri($"http://127.0.0.1:{port}/");
    }

    public async Task<bool> AcceptsConnectionsAsync(int port, CancellationToken cancellationToken)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        patience.CancelAfter(Timeout);
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, patience.Token);
            return true;
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return false;
        }
    }

    private static async Task<JsonElement?> ReadJsonAsync(HttpClient client, Uri uri, string? secret, CancellationToken cancellationToken)
    {
        using (client)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                if (!string.IsNullOrEmpty(secret))
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
                }

                using var response = await client.SendAsync(request, cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    return null;
                }

                using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
                return document.RootElement.Clone();
            }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or JsonException)
            {
                return null;
            }
        }
    }

    // The installer talks only to this machine: never through a proxy, never following a redirect.
    private static HttpClient CreateClient(string? socketPath)
    {
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false, ConnectTimeout = Timeout };
        if (socketPath is not null)
        {
            handler.ConnectCallback = async (_, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            };
        }

        return new HttpClient(handler) { Timeout = Timeout };
    }
}
