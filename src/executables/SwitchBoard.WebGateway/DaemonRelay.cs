using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Forwarder;

namespace SwitchBoard.WebGateway;

/// <summary>Passes one API call on to the daemon and its answer back.</summary>
internal sealed class DaemonRelay(IHttpForwarder forwarder, IOptions<WebGatewayOptions> options) : IDisposable
{
    /// <summary>
    /// How long a connection to the daemon is kept with nothing on it. The daemon closes an idle connection
    /// after thirty seconds; the gateway lets go of one in half that, so it never sends a request on a
    /// connection the daemon is closing. The dashboard asks again every five seconds, so one in use stays.
    /// </summary>
    internal static readonly TimeSpan IdleConnectionLifetime = TimeSpan.FromSeconds(15);

    private static readonly ForwarderRequestConfig Config = new() { ActivityTimeout = TimeSpan.FromSeconds(30) };

    private readonly string _daemon = options.Value.Daemon.ToString();
    private readonly DaemonRelayTransformer _transformer = new();

    // The daemon is on this machine: reached directly, never through a proxy, following no redirect, and with
    // no cookie jar. Bodies are passed through as they are.
    private readonly HttpMessageInvoker _client = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = System.Net.DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        PooledConnectionIdleTimeout = IdleConnectionLifetime,
        ActivityHeadersPropagator = null,

        // SECURITY INVARIANT: the daemon is accepted by its key and by nothing else: not by a name, not by an
        // authority, not by what this Mac's trust store says. A pin that was never read accepts nothing, so a
        // gateway that could not read the daemon's certificate passes no call on at all.
        SslOptions =
        {
            RemoteCertificateValidationCallback = options.Value.ReadDaemonPin().GetValueOrDefault().Accepts(),
            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
        },
    });

    public async Task ForwardAsync(HttpContext context)
    {
        var error = await forwarder.SendAsync(context, _daemon, _client, Config, _transformer);
        if (error != ForwarderError.None && !context.Response.HasStarted)
        {
            // Said the way the daemon says things, so the dashboard can show it.
            context.Response.Headers.CacheControl = "no-store";
            await Results.Problem(title: "The daemon did not answer.", statusCode: context.Response.StatusCode).ExecuteAsync(context);
        }
    }

    public void Dispose() => _client.Dispose();
}

internal sealed class DaemonRelayTransformer : HttpTransformer
{
    private static readonly string[] NotPassedOn = ["Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "Origin"];

    public override async ValueTask TransformRequestAsync(
        HttpContext httpContext,
        HttpRequestMessage proxyRequest,
        string destinationPrefix,
        CancellationToken cancellationToken)
    {
        await base.TransformRequestAsync(httpContext, proxyRequest, destinationPrefix, cancellationToken);

        // SECURITY INVARIANT: the gateway adds nothing to a request and vouches for nothing. The caller's own
        // Authorization header goes through untouched and is the only credential the daemon ever sees; nothing
        // the gateway or the browser says about where a request came from is passed on as if it were a fact.
        foreach (var header in NotPassedOn)
        {
            proxyRequest.Headers.Remove(header);
        }

        // The daemon is addressed by its own loopback name, not by whatever name the browser used.
        proxyRequest.Headers.Host = null;
    }

    public override async ValueTask<bool> TransformResponseAsync(
        HttpContext httpContext,
        HttpResponseMessage? proxyResponse,
        CancellationToken cancellationToken)
    {
        var copied = await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken);

        var headers = httpContext.Response.Headers;
        foreach (var header in headers.Keys.Where(IsWithheld).ToList())
        {
            headers.Remove(header);
        }

        // What the API answers is for whoever holds the token, now. A browser keeps no copy.
        headers.CacheControl = "no-store";
        return copied;
    }

    private static bool IsWithheld(string name) =>
        name.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Server", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase);
}
