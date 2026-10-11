using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using SwitchBoard.Transport;

namespace SwitchBoard.WebGateway.Tests;

/// <summary>
/// Throwaway identities for a gateway under test and the daemon it talks to, as the installer would make them,
/// and the two ways a test reaches the gateway: as a browser that goes by the dashboard's key, and by hand.
/// </summary>
internal sealed class TestIdentities : IDisposable
{
    public const string DashboardName = CertificateScope.DashboardName;

    private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-gateway-identities-").FullName;

    public TestIdentities()
    {
        var now = DateTimeOffset.UtcNow;
        Daemon = TransportIdentity.Make(CertificateScope.Daemon, now);
        Dashboard = TransportIdentity.Make(CertificateScope.Dashboard, now);
        DaemonCertificate = Keep("daemon.crt", Daemon.CertificatePem, key: false);
        DashboardCertificate = Keep("dashboard.crt", Dashboard.CertificatePem, key: false);
        DashboardKey = Keep("dashboard.key", Dashboard.KeyPem, key: true);
    }

    public TransportIdentity Daemon { get; }

    public TransportIdentity Dashboard { get; }

    public string DaemonCertificate { get; }

    public string DashboardCertificate { get; }

    public string DashboardKey { get; }

    public ServerPin DashboardPin => ServerPin.Of(Dashboard.Certificate());

    /// <summary>Writes an identity's part to a file of this fixture's, a key for its owner alone.</summary>
    public string Keep(string name, string text, bool key)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, text);
        if (key)
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return path;
    }

    /// <summary>What a gateway is told so that it serves with the dashboard's identity and binds to the daemon's key.</summary>
    public Dictionary<string, string?> GatewaySettings() => new()
    {
        ["Transport:Certificate"] = DashboardCertificate,
        ["Transport:Key"] = DashboardKey,
        ["Web:DaemonCertificate"] = DaemonCertificate,
    };

    /// <summary>
    /// A browser's way to the gateway: the name is the dashboard's own, which is loopback, and the gateway is
    /// accepted by the dashboard's key, as an account that trusted the certificate would accept it.
    /// </summary>
    public HttpClient Browser(int port) => new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectCallback = async (_, cancellation) =>
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), cancellation);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
        SslOptions = { RemoteCertificateValidationCallback = DashboardPin.Accepts() },
    })
    {
        BaseAddress = new Uri($"https://{DashboardName}:{port}"),
    };

    /// <summary>A connection made by hand: TLS under the dashboard's name, accepted by its key.</summary>
    public async Task<SslStream> SecureAsync(Stream connection)
    {
        var secured = new SslStream(connection, leaveInnerStreamOpen: true);
        await secured.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = DashboardName,
            RemoteCertificateValidationCallback = DashboardPin.Accepts(),
        });
        return secured;
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
