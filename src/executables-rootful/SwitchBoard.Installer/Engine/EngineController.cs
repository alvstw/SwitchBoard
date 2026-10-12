using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SwitchBoard.Transport;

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

/// <summary>What a check that one of SwitchBoard's own programs is up saw.</summary>
/// <param name="IsUp">It finished a handshake with the key it is bound to, and answered as that program does.</param>
/// <param name="Saw">What was seen, in words for a person. It is said when the program is not up.</param>
public sealed record ServiceAnswer(bool IsUp, string Saw)
{
    public static ServiceAnswer Up { get; } = new(true, "it presented its key and answered");

    public static ServiceAnswer NotUp(string saw) => new(false, saw);
}

/// <summary>
/// The few questions the installer asks: of an engine's controller, what it reports and whether it answers at
/// all; of SwitchBoard's own programs, whether they are up.
/// </summary>
public interface IEngineController
{
    /// <summary>Why a TCP controller address cannot be asked on this Mac; null when it can.</summary>
    string? TcpAddressRefusal(string address);

    /// <summary>Reads what the engine reports about itself over a TCP controller on this Mac.</summary>
    Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken);

    /// <summary>Reads what the engine reports about itself over its Unix socket.</summary>
    Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken);

    /// <summary>Asks a TCP address on this Mac for the engine's version, without any secret, as any local process could.</summary>
    Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken);

    /// <summary>
    /// Whether SwitchBoard's own daemon answers its health check on a loopback port, over TLS, presenting the
    /// key of <paramref name="pin"/>. Anything else on that port is not the daemon.
    /// </summary>
    Task<ServiceAnswer> DaemonIsHealthyAsync(int port, ServerPin pin, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the web gateway, presenting the key of <paramref name="pin"/>, serves the dashboard under its
    /// own name on a loopback port and reaches the daemon through it.
    /// </summary>
    Task<ServiceAnswer> DashboardIsServedAsync(int port, ServerPin pin, CancellationToken cancellationToken);

    /// <summary>Whether something on this machine accepts a connection on a loopback port.</summary>
    Task<bool> AcceptsConnectionsAsync(int port, CancellationToken cancellationToken);
}

public sealed class HttpEngineController : IEngineController
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(3);

    private readonly Func<IReadOnlyList<IPAddress>> _localAddresses;
    private readonly Func<HttpMessageHandler> _tcpHandler;

    public HttpEngineController() : this(LocalAddresses, () => CreateHandler(null))
    {
    }

    internal HttpEngineController(Func<IReadOnlyList<IPAddress>> localAddresses, Func<HttpMessageHandler> tcpHandler)
    {
        _localAddresses = localAddresses;
        _tcpHandler = tcpHandler;
    }

    // SECURITY INVARIANT: a configured controller is asked, with or without its secret, only at loopback
    // or an address one of this Mac's interfaces holds at the moment of asking. A wildcard means loopback.
    // Failure to read the interfaces refuses the request; no name is resolved, proxy used, or redirect followed.
    public string? TcpAddressRefusal(string address)
    {
        if (ToBaseUri(address) is not { } controller)
        {
            return "external-controller names an address without a port that can be read.";
        }

        var host = address[..address.LastIndexOf(':')].Trim('[', ']');
        if (host is not ("" or "localhost") && !IPAddress.TryParse(host, out _))
        {
            return "external-controller must name a loopback address or an address of this Mac, not a hostname.";
        }

        var named = IPAddress.Parse(controller.Host.Trim('[', ']'));
        if (IPAddress.IsLoopback(named))
        {
            return null;
        }

        try
        {
            return _localAddresses().Contains(named)
                ? null
                : "external-controller is not an address of this Mac. Use a loopback address or an address of one of this Mac's interfaces.";
        }
        catch (Exception failure) when (failure is NetworkInformationException or SocketException)
        {
            return "external-controller cannot be checked against this Mac's interfaces. Nothing is sent; try again once they can be read.";
        }
    }

    private static IReadOnlyList<IPAddress> LocalAddresses() =>
        [.. NetworkInterface.GetAllNetworkInterfaces().SelectMany(network => network.GetIPProperties().UnicastAddresses).Select(address => address.Address)];

    public Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken) =>
        TcpAddressRefusal(address) is null && ToBaseUri(address) is { } controller
            ? ReadJsonAsync(new HttpClient(_tcpHandler()) { Timeout = Timeout }, new Uri(controller, "configs"), secret, cancellationToken)
            : Task.FromResult<JsonElement?>(null);

    public Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken) =>
        ReadJsonAsync(CreateClient(socketPath), new Uri("http://engine.invalid/configs"), secret: null, cancellationToken);

    public async Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken)
    {
        if (TcpAddressRefusal(address) is not null || ToBaseUri(address) is not { } controller)
        {
            return ControllerAnswer.None;
        }

        try
        {
            using var client = new HttpClient(_tcpHandler()) { Timeout = Timeout };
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

    public Task<ServiceAnswer> DaemonIsHealthyAsync(int port, ServerPin pin, CancellationToken cancellationToken) =>
        AskBoundAsync(port, pin, async client =>
        {
            using var health = await client.GetAsync(new Uri($"https://127.0.0.1:{port}/health"), cancellationToken);
            return health.IsSuccessStatusCode
                ? ServiceAnswer.Up
                : ServiceAnswer.NotUp($"what answers on port {port} presented the daemon's key and answered {(int)health.StatusCode} to /health");
        });

    public Task<ServiceAnswer> DashboardIsServedAsync(int port, ServerPin pin, CancellationToken cancellationToken) =>
        AskBoundAsync(port, pin, async client =>
        {
            // Asked for by the dashboard's own name, the only one the web gateway answers to. The name is said
            // in the request and is never looked up: the connection goes to this Mac's loopback.
            var dashboard = new Uri($"https://{CertificateScope.DashboardName}:{port}/");
            using var page = await client.GetAsync(dashboard, cancellationToken);
            using var health = await client.GetAsync(new Uri(dashboard, "health"), cancellationToken);

            // The page comes from the gateway itself; the health check comes from the daemon, through it.
            var kind = page.Content.Headers.ContentType?.MediaType;
            return page.IsSuccessStatusCode && kind == "text/html" && health.IsSuccessStatusCode
                ? ServiceAnswer.Up
                : ServiceAnswer.NotUp(
                    $"what answers on port {port} presented the dashboard's key, answered {(int)page.StatusCode} ({kind ?? "no content type"}) for the dashboard's page, "
                    + $"and {(int)health.StatusCode} for the daemon's /health through it");
        });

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

    // SECURITY INVARIANT: one of SwitchBoard's own programs counts as up only when what answers on its port
    // finished a TLS handshake with the key of the certificate the installer made for it. It is accepted by
    // that key and by nothing else: not by a name, not by what this Mac's trust store says, and not by a
    // date. A process that merely took the port, whether it answers in plain HTTP or with a key of its own,
    // is never the service, and is sent no request at all. The connection goes to this Mac's loopback whatever
    // the address says, so no name is looked up; and nothing is fetched for a certificate that was presented,
    // so that what took the port cannot have root ask another machine for anything.
    private static async Task<ServiceAnswer> AskBoundAsync(int port, ServerPin pin, Func<HttpClient, Task<ServiceAnswer>> ask)
    {
        string? presented = null;
        var accepts = pin.Accepts();
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = Timeout,
            SslOptions = new SslClientAuthenticationOptions
            {
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                CertificateChainPolicy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true },
                RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                {
                    var accepted = accepts(sender, certificate, chain, errors);
                    if (!accepted)
                    {
                        presented = KeyOf(certificate);
                    }

                    return accepted;
                },
            },
            ConnectCallback = async (_, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };

        using var client = new HttpClient(handler) { Timeout = Timeout };
        try
        {
            return await ask(client);
        }
        catch (HttpRequestException) when (presented is not null)
        {
            return ServiceAnswer.NotUp($"what answers on port {port} presented another key, {presented}");
        }
        catch (HttpRequestException refused) when (refused.InnerException is SocketException)
        {
            return ServiceAnswer.NotUp($"nothing accepts a connection on port {port}");
        }
        catch (HttpRequestException failed) when (failed.InnerException is AuthenticationException or IOException)
        {
            return ServiceAnswer.NotUp($"what answers on port {port} did not finish a TLS handshake: it is not a program that serves with a key");
        }
        catch (HttpRequestException failed)
        {
            return ServiceAnswer.NotUp($"what answers on port {port} could not be asked ({failed.HttpRequestError})");
        }
        catch (TaskCanceledException)
        {
            return ServiceAnswer.NotUp($"nothing answered on port {port} within {Timeout.TotalSeconds:0} seconds");
        }
    }

    /// <summary>The key a certificate that was presented carries, as a pin, for saying what was seen.</summary>
    private static string KeyOf(X509Certificate? certificate)
    {
        if (certificate is null)
        {
            return "no certificate at all";
        }

        try
        {
            using var read = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
            return ServerPin.Of(read).ToString();
        }
        catch (CryptographicException)
        {
            return "a certificate that cannot be read";
        }
    }

    // The installer talks only to this machine: never through a proxy, never following a redirect.
    private static HttpClient CreateClient(string? socketPath) => new(CreateHandler(socketPath)) { Timeout = Timeout };

    private static SocketsHttpHandler CreateHandler(string? socketPath)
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

        return handler;
    }
}
