using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace SwitchBoard.Transport.Tests;

/// <summary>
/// The binding, over a real connection on loopback: a client that holds a pin finishes a handshake with the
/// server whose key that is, and with nothing else. Each server here listens on a port the system picked and
/// is gone when the test ends.
/// </summary>
public sealed class ServerBindingTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    // A token as a client would send it once it trusted the other end. No test may see it arrive at a stand-in.
    private const string Secret = "sb_0123456789abcdef0123456789abcdef_never-to-be-sent-to-anything-but-the-daemon";

    /// <summary>Serves one connection with an identity and answers with what it was sent, or says how the handshake ended.</summary>
    private static async Task<(int Port, Task<string> Served)> ServeOnceAsync(TransportIdentity? identity)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        async Task<string> Serve()
        {
            try
            {
                using var accepted = await listener.AcceptTcpClientAsync().WaitAsync(Patience);
                await using var stream = accepted.GetStream();
                if (identity is null)
                {
                    // Something that took the port and speaks no TLS at all: it reads whatever comes.
                    var plain = new byte[512];
                    var count = await stream.ReadAsync(plain).AsTask().WaitAsync(Patience);
                    return Encoding.Latin1.GetString(plain, 0, count);
                }

                using var certificate = identity.ForServing();
                await using var tls = new SslStream(stream);
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }).WaitAsync(Patience);
                var buffer = new byte[512];
                var read = await tls.ReadAsync(buffer).AsTask().WaitAsync(Patience);
                await tls.WriteAsync(Encoding.UTF8.GetBytes("served"));
                return Encoding.UTF8.GetString(buffer, 0, read);
            }
            catch (Exception ended) when (ended is IOException or AuthenticationException or SocketException or TimeoutException)
            {
                return $"ended: {ended.GetType().Name}";
            }
            finally
            {
                listener.Stop();
            }
        }

        await Task.Yield();
        return (port, Serve());
    }

    /// <summary>Connects, binds to a pin, and sends the secret only once the handshake has finished.</summary>
    private static async Task<string> CallAsync(int port, ServerPin pin, string host = "localhost")
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(Patience);
        await using var tls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, pin.Accepts());
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }).WaitAsync(Patience);
        await tls.WriteAsync(Encoding.UTF8.GetBytes(Secret));
        var buffer = new byte[64];
        var read = await tls.ReadAsync(buffer).AsTask().WaitAsync(Patience);
        return Encoding.UTF8.GetString(buffer, 0, read);
    }

    [Fact]
    public async Task A_client_that_holds_the_daemons_pin_reaches_the_daemon()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var certificate = daemon.Certificate();
        var (port, served) = await ServeOnceAsync(daemon);

        var answer = await CallAsync(port, ServerPin.Of(certificate));

        Assert.Equal("served", answer);
        Assert.Equal(Secret, await served.WaitAsync(Patience));
    }

    // SECURITY INVARIANT: a process that took the daemon's port is never sent a token. It can present any
    // certificate it likes, one with the same names and the same look among them, and the handshake ends
    // before the client has written a byte of its own.
    [Fact]
    public async Task Something_else_on_the_port_with_a_certificate_of_its_own_is_refused_and_is_sent_nothing()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        var squatter = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var certificate = daemon.Certificate();
        var (port, served) = await ServeOnceAsync(squatter);

        await Assert.ThrowsAnyAsync<AuthenticationException>(() => CallAsync(port, ServerPin.Of(certificate)));

        var received = await served.WaitAsync(Patience);
        Assert.DoesNotContain(Secret, received, StringComparison.Ordinal);
        Assert.DoesNotContain("sb_", received, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Something_else_on_the_port_that_speaks_no_tls_is_sent_nothing_of_the_clients_own()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var certificate = daemon.Certificate();
        var (port, served) = await ServeOnceAsync(identity: null);

        await Assert.ThrowsAnyAsync<Exception>(() => CallAsync(port, ServerPin.Of(certificate)));

        // What it read is the beginning of a handshake, which names no token.
        Assert.DoesNotContain("sb_", await served.WaitAsync(Patience), StringComparison.Ordinal);
    }

    // The binding is to the key and to nothing else: not to the name that was asked for, and not to what this
    // Mac's trust store says of a certificate that signs for itself.
    [Fact]
    public async Task The_binding_is_to_the_key_whatever_name_was_asked_for()
    {
        var daemon = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var certificate = daemon.Certificate();
        var (port, served) = await ServeOnceAsync(daemon);

        Assert.Equal("served", await CallAsync(port, ServerPin.Of(certificate), host: "a-name-the-certificate-does-not-have.example"));
        await served.WaitAsync(Patience);
    }

    [Fact]
    public void A_pin_is_written_as_curl_takes_it_and_is_the_keys_not_the_certificates()
    {
        var identity = TransportIdentity.Make(CertificateScope.Daemon, Now);
        using var certificate = identity.Certificate();
        using var served = identity.ForServing();
        using var another = TransportIdentity.Make(CertificateScope.Daemon, Now).Certificate();

        var pin = ServerPin.Of(certificate);

        Assert.Matches("^sha256//[A-Za-z0-9+/]{43}=$", pin.ToString());
        Assert.True(pin.Matches(certificate));
        Assert.True(pin.Matches(served));
        Assert.Equal(pin, ServerPin.Of(served));
        Assert.False(pin.Matches(another));
        Assert.NotEqual(pin, ServerPin.Of(another));
    }

    // SECURITY INVARIANT: a pin that was never set accepts nothing. A client that was not told whom to accept
    // does not fall back to accepting anyone.
    [Fact]
    public void A_pin_that_was_never_set_matches_nothing_and_accepts_nothing()
    {
        using var certificate = TransportIdentity.Make(CertificateScope.Daemon, Now).Certificate();
        var unset = default(ServerPin);

        Assert.False(unset.Matches(certificate));
        Assert.False(unset.Accepts()(new object(), certificate, null, SslPolicyErrors.None));
        Assert.False(ServerPin.Of(certificate).Accepts()(new object(), null, null, SslPolicyErrors.None));
        Assert.Equal("no pin", unset.ToString());
    }

    [Fact]
    public void An_identity_is_read_back_from_the_two_files_it_is_kept_in()
    {
        var directory = Directory.CreateTempSubdirectory("switchboard-transport-tests-").FullName;
        try
        {
            var made = TransportIdentity.Make(CertificateScope.Dashboard, Now);
            File.WriteAllText(Path.Combine(directory, "certificate.pem"), made.CertificatePem);
            File.WriteAllText(Path.Combine(directory, "key.pem"), made.KeyPem);

            var read = TransportIdentity.Read(Path.Combine(directory, "certificate.pem"), Path.Combine(directory, "key.pem"));

            Assert.Equal(made, read);
            using var serving = read.ForServing();
            Assert.True(serving.HasPrivateKey);
            Assert.StartsWith("-----BEGIN CERTIFICATE-----", made.CertificatePem, StringComparison.Ordinal);
            Assert.StartsWith("-----BEGIN PRIVATE KEY-----", made.KeyPem, StringComparison.Ordinal);
            Assert.DoesNotContain("PRIVATE", made.CertificatePem, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    // launchd did not start a test. The program that asks is told so, and may then bind a port of its own.
    [Fact]
    public void A_program_that_launchd_did_not_start_is_told_so()
    {
        var answer = LaunchdSockets.Take("Listeners");

        Assert.Equal(LaunchdSocketsAnswer.NotStartedByLaunchd, answer.Answer);
        Assert.Empty(answer.Handles);
    }
}
