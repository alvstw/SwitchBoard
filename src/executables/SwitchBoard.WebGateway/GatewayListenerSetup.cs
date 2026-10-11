using System.Security.Authentication;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Options;
using SwitchBoard.Transport;

namespace SwitchBoard.WebGateway;

/// <summary>
/// The dashboard's one way in: TLS on loopback, with the gateway's own identity, on the sockets launchd holds
/// for it when launchd started it and on its own port otherwise. Everything is decided by
/// <see cref="Serving"/>, which the daemon goes through as well, so the two cannot differ in what they check.
/// </summary>
internal sealed class GatewayListenerSetup(
    IOptions<WebGatewayOptions> gateway,
    IOptions<GatewayTransportOptions> transport,
    TimeProvider time,
    ILoggerFactory loggers) : IConfigureOptions<KestrelServerOptions>, IDisposable
{
    private ServingStart? _start;

    /// <summary>How long a connection may take over its handshake. As long as it may take over its headers.</summary>
    public static readonly TimeSpan HandshakeTimeout = GatewayListenerLimits.RequestHeadersTimeout;

    public void Configure(KestrelServerOptions options)
    {
        // SECURITY INVARIANT: the gateway listens where this method says and nowhere else. The server would
        // also read listeners from its settings; it is given none to read, so no file and no variable of the
        // environment can add a way in, plain or otherwise.
        options.Configure();

        var port = gateway.Value.Port;
        var start = Serving.Prepare(transport.Value.ToSettings(), CertificateScope.Dashboard, SocketNames.Dashboard, port, time.GetUtcNow());
        _start?.Dispose();
        _start = start;
        if (!start.MayServe)
        {
            throw new OptionsValidationException(GatewayTransportOptions.SectionName, typeof(GatewayTransportOptions), start.Problems);
        }

        var logger = loggers.CreateLogger(typeof(GatewayListenerSetup).FullName!);
        foreach (var remark in start.Remarks)
        {
            logger.LogWarning("{Remark}", remark);
        }

        logger.LogInformation(
            "The dashboard is served at https://{Name}:{Port}, {How}. Its certificate's key is {Pin}.",
            CertificateScope.DashboardName,
            port,
            start.Handles.Count > 0 ? "on the sockets launchd holds" : "on a port of its own",
            ServerPin.Of(start.Certificate!).ToString());

        // SECURITY INVARIANT: the gateway listens on loopback only, and no setting widens that. It is a way to
        // the control surface of a root process. Sockets launchd handed over were held to loopback and to this
        // port before they got here.
        if (start.Handles.Count == 0)
        {
            options.ListenLocalhost(port, Secure);
        }
        else
        {
            foreach (var handle in start.Handles)
            {
                options.ListenHandle((ulong)handle, Secure);
            }
        }

        void Secure(ListenOptions listen)
        {
            // One request at a time on a connection, as the bounds on the listener assume, and nothing older
            // than TLS 1.2. No browser presents a certificate: a caller is known by its token.
            listen.Protocols = HttpProtocols.Http1;
            listen.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = start.Certificate,
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ClientCertificateMode = ClientCertificateMode.NoCertificate,
                HandshakeTimeout = HandshakeTimeout,
            });
        }
    }

    /// <summary>
    /// Lets go of the key, which removes it from where the Mac kept it. The program's own teardown calls this,
    /// whether it ever served or not.
    /// </summary>
    public void Dispose() => _start?.Dispose();
}
