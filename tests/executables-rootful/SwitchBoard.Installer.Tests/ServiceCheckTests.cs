using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The installer's own checks that the daemon and the web gateway are up, asked for real over loopback of
/// listeners that exist only for the test. Each listens on a port the system picked and is gone when the test
/// ends. No program of SwitchBoard's is involved, and no port of an installation is asked.
/// </summary>
public sealed class ServiceCheckTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private readonly HttpEngineController _controller = new();

    /// <summary>
    /// Something on a port: with an identity it serves TLS with it, without one it speaks plain HTTP. Either
    /// way it answers 200 to whatever it is asked, as a process that merely took the port would.
    /// </summary>
    private sealed class Listener : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly TransportIdentity? _identity;
        private readonly System.Security.Cryptography.X509Certificates.X509Certificate2? _served;
        private readonly CancellationTokenSource _stopped = new();
        private readonly Task _serving;

        public Listener(TransportIdentity? identity, int status = 200)
        {
            _identity = identity;
            _served = identity?.ForServing();
            Status = status;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _serving = Task.Run(ServeAsync);
        }

        public int Port { get; }

        public int Status { get; }

        /// <summary>Everything that reached it as a request, head by head. Empty when no request ever did.</summary>
        public List<string> Requests { get; } = [];

        /// <summary>The first bytes each connection sent, as text: what a listener that speaks no TLS would read.</summary>
        public List<string> Received { get; } = [];

        private async Task ServeAsync()
        {
            while (!_stopped.IsCancellationRequested)
            {
                TcpClient accepted;
                try
                {
                    accepted = await _listener.AcceptTcpClientAsync(_stopped.Token);
                }
                catch (Exception ended) when (ended is OperationCanceledException or SocketException or ObjectDisposedException)
                {
                    return;
                }

                using (accepted)
                {
                    try
                    {
                        await ServeOneAsync(accepted.GetStream());
                    }
                    catch (Exception ended) when (ended is IOException or AuthenticationException or SocketException or TimeoutException or OperationCanceledException)
                    {
                        // The other end gave up, which is what a client does that was shown the wrong key.
                    }
                }
            }
        }

        private async Task ServeOneAsync(NetworkStream connection)
        {
            Stream stream = connection;
            if (_served is not null)
            {
                var tls = new SslStream(connection);
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _served }).WaitAsync(Patience);
                stream = tls;
            }

            var buffer = new byte[4096];
            var head = new StringBuilder();
            while (!head.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                var read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
                if (read == 0)
                {
                    break;
                }

                head.Append(Encoding.Latin1.GetString(buffer, 0, read));
                if (_served is null && !head.ToString().StartsWith("GET ", StringComparison.Ordinal))
                {
                    // Not a request: the beginning of a handshake. It is answered all the same, in the plain.
                    break;
                }
            }

            lock (Received)
            {
                Received.Add(head.ToString());
                if (head.ToString().StartsWith("GET ", StringComparison.Ordinal))
                {
                    Requests.Add(head.ToString());
                }
            }

            var page = head.ToString().StartsWith("GET / ", StringComparison.Ordinal);
            var body = page ? "<html>dashboard</html>" : """{"status":"ok"}""";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {Status} Answered\r\nContent-Type: {(page ? "text/html" : "application/json")}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
            await stream.FlushAsync();
        }

        public void Dispose()
        {
            _stopped.Cancel();
            _listener.Stop();
            _serving.Wait(Patience);
            _served?.Dispose();
            _stopped.Dispose();
            GC.KeepAlive(_identity);
        }
    }

    private static ServerPin PinOf(TransportIdentity identity)
    {
        using var certificate = identity.Certificate();
        return ServerPin.Of(certificate);
    }

    [Fact]
    public async Task The_daemon_is_up_when_what_answers_presents_the_key_of_its_certificate()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var listener = new Listener(daemon);

        var answer = await _controller.DaemonIsHealthyAsync(listener.Port, PinOf(daemon), CancellationToken.None);

        Assert.True(answer.IsUp, answer.Saw);
        Assert.StartsWith("GET /health HTTP/1.1", Assert.Single(listener.Requests), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: a process that merely took the daemon's port is not the daemon. It answers 200 to
    // everything, in plain HTTP, and the installer does not take that for the service.
    [Fact]
    public async Task Something_on_the_daemons_port_that_answers_200_in_plain_http_is_not_the_daemon()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var listener = new Listener(identity: null);

        var answer = await _controller.DaemonIsHealthyAsync(listener.Port, PinOf(daemon), CancellationToken.None);

        Assert.False(answer.IsUp);
        Assert.Contains($"what answers on port {listener.Port} did not finish a TLS handshake", answer.Saw, StringComparison.Ordinal);

        // It was sent the beginning of a handshake, and no request.
        Assert.Empty(listener.Requests);
        Assert.All(listener.Received, received => Assert.DoesNotContain("/health", received, StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: neither is one that serves TLS with a key of its own, however much its certificate
    // looks like the daemon's: the same scope, the same names, made the same way. The installer binds to the
    // key, says which key it met, and sends it no request.
    [Fact]
    public async Task Something_on_the_daemons_port_that_answers_200_over_tls_with_another_key_is_not_the_daemon()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        var squatter = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var listener = new Listener(squatter);

        var answer = await _controller.DaemonIsHealthyAsync(listener.Port, PinOf(daemon), CancellationToken.None);

        Assert.False(answer.IsUp);
        Assert.Equal($"what answers on port {listener.Port} presented another key, {PinOf(squatter)}", answer.Saw);
        Assert.Empty(listener.Requests);
    }

    [Fact]
    public async Task The_daemon_with_its_own_key_that_does_not_answer_its_health_check_is_not_up()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var listener = new Listener(daemon, status: 503);

        var answer = await _controller.DaemonIsHealthyAsync(listener.Port, PinOf(daemon), CancellationToken.None);

        Assert.False(answer.IsUp);
        Assert.Contains("presented the daemon's key and answered 503 to /health", answer.Saw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_port_where_nothing_listens_is_not_a_service()
    {
        var identity = TransportIdentity.Make(CertificateScope.Daemon, Now);
        int unused;
        using (var listener = new Listener(identity: null))
        {
            unused = listener.Port;
        }

        var daemon = await _controller.DaemonIsHealthyAsync(unused, PinOf(identity), CancellationToken.None);
        var dashboard = await _controller.DashboardIsServedAsync(unused, PinOf(identity), CancellationToken.None);

        Assert.False(daemon.IsUp);
        Assert.Equal($"nothing accepts a connection on port {unused}", daemon.Saw);
        Assert.False(dashboard.IsUp);
    }

    // The dashboard is asked for by its own name, the only one the web gateway answers to, and that name is
    // said in the request and never looked up: the connection goes to this Mac's loopback.
    [Fact]
    public async Task The_dashboard_is_served_when_what_answers_presents_its_key_and_is_asked_by_its_own_name()
    {
        var dashboard = TransportIdentity.Make(CertificateScope.Dashboard, Now);
        using var listener = new Listener(dashboard);

        var answer = await _controller.DashboardIsServedAsync(listener.Port, PinOf(dashboard), CancellationToken.None);

        Assert.True(answer.IsUp, answer.Saw);
        Assert.Equal(2, listener.Requests.Count);
        Assert.StartsWith("GET / HTTP/1.1", listener.Requests[0], StringComparison.Ordinal);
        Assert.StartsWith("GET /health HTTP/1.1", listener.Requests[1], StringComparison.Ordinal);
        Assert.All(listener.Requests, request => Assert.Contains($"Host: {CertificateScope.DashboardName}:{listener.Port}\r\n", request, StringComparison.OrdinalIgnoreCase));
    }

    // SECURITY INVARIANT: what took the web gateway's port is not the web gateway, whether it answers in plain
    // HTTP or with a key of its own.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Something_on_the_dashboards_port_that_answers_200_is_not_the_web_gateway(bool overTlsWithAnotherKey)
    {
        var dashboard = TransportIdentity.Make(CertificateScope.Dashboard, Now);
        var squatter = TransportIdentity.Make(CertificateScope.Dashboard, Now);
        using var listener = new Listener(overTlsWithAnotherKey ? squatter : null);

        var answer = await _controller.DashboardIsServedAsync(listener.Port, PinOf(dashboard), CancellationToken.None);

        Assert.False(answer.IsUp);
        Assert.Contains(
            overTlsWithAnotherKey ? $"presented another key, {PinOf(squatter)}" : "did not finish a TLS handshake",
            answer.Saw,
            StringComparison.Ordinal);
        Assert.Empty(listener.Requests);
    }

    // The daemon's key does not make something the dashboard: each check is bound to its own certificate.
    [Fact]
    public async Task The_daemons_key_on_the_dashboards_port_is_not_the_web_gateway()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        var dashboard = TransportIdentity.Make(CertificateScope.Dashboard, Now);
        using var listener = new Listener(daemon);

        Assert.False((await _controller.DashboardIsServedAsync(listener.Port, PinOf(dashboard), CancellationToken.None)).IsUp);
        Assert.Empty(listener.Requests);
    }

    [Fact]
    public async Task A_web_gateway_with_its_own_key_that_does_not_reach_the_daemon_is_not_serving()
    {
        var dashboard = TransportIdentity.Make(CertificateScope.Dashboard, Now);
        using var listener = new Listener(dashboard, status: 502);

        var answer = await _controller.DashboardIsServedAsync(listener.Port, PinOf(dashboard), CancellationToken.None);

        Assert.False(answer.IsUp);
        Assert.Contains("presented the dashboard's key, answered 502", answer.Saw, StringComparison.Ordinal);
    }
}
