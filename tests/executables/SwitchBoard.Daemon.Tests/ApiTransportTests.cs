using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Transport;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The API's way in, on a real server: TLS on loopback with the daemon's own identity, and nothing else. A
/// client that holds the daemon's key reaches it; anything plain, anything bound to another key, and anything
/// a setting tried to add does not.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed class ApiTransportTests : IDisposable
{
    private readonly string _scratch = Directory.CreateTempSubdirectory("switchboard-daemon-transport-").FullName;
    private readonly List<IDisposable> _made = [];

    public void Dispose()
    {
        _made.ForEach(made => made.Dispose());
        Directory.Delete(_scratch, recursive: true);
    }

    private static int AFreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private DaemonFactory ADaemon(int port, Action<DaemonFactory>? set = null)
    {
        var daemon = new DaemonFactory { Settings = { ["App:Port"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture) } };
        _made.Add(daemon);
        set?.Invoke(daemon);
        daemon.UseKestrel();
        return daemon;
    }

    /// <summary>A client that accepts a server by the key of one certificate and by nothing else.</summary>
    private HttpClient BoundTo(string certificatePath)
    {
        var pin = ServerPin.Of(X509Certificate2.CreateFromPem(File.ReadAllText(certificatePath)));
        var handler = new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(5) };
        handler.SslOptions.RemoteCertificateValidationCallback = pin.Accepts();
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        _made.Add(client);
        return client;
    }

    private string AnIdentity(CertificateScope scope, string name, DateTimeOffset? madeAt = null)
    {
        var identity = TransportIdentity.Make(scope, madeAt ?? DateTimeOffset.UtcNow);
        File.WriteAllText(Path.Combine(_scratch, name + ".crt"), identity.CertificatePem);
        File.WriteAllText(Path.Combine(_scratch, name + ".key"), identity.KeyPem);
        File.SetUnixFileMode(Path.Combine(_scratch, name + ".key"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return Path.Combine(_scratch, name);
    }

    // SECURITY INVARIANT: the API is served over TLS with the daemon's own key and in no other way. A caller
    // that holds the key reaches it on both loopback addresses; a plain request gets no answer.
    [Fact]
    public async Task The_api_answers_over_tls_to_a_client_that_holds_its_key_and_gives_plain_http_nothing()
    {
        var port = AFreePort();
        var daemon = ADaemon(port);
        daemon.StartServer();
        var client = BoundTo(daemon.CertificatePath);

        using var four = await client.GetAsync(new Uri($"https://127.0.0.1:{port}/health"));
        using var six = await client.GetAsync(new Uri($"https://[::1]:{port}/health"));
        using var byName = await client.GetAsync(new Uri($"https://localhost:{port}/health"));

        Assert.Equal(HttpStatusCode.OK, four.StatusCode);
        Assert.Equal(HttpStatusCode.OK, six.StatusCode);
        Assert.Equal(HttpStatusCode.OK, byName.StatusCode);
        Assert.Equal(new Version(1, 1), four.Version);
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => client.GetAsync(new Uri($"http://127.0.0.1:{port}/health")));
    }

    // SECURITY INVARIANT: a client binds to the daemon's key. One that holds another key does not finish the
    // handshake, so it never sends a token; neither does one that goes by this Mac's trust store.
    [Fact]
    public async Task A_client_bound_to_another_key_or_to_the_systems_trust_does_not_get_through()
    {
        var port = AFreePort();
        var daemon = ADaemon(port);
        daemon.StartServer();
        var other = BoundTo(AnIdentity(CertificateScope.Daemon, "another") + ".crt");
        var bySystemTrust = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        _made.Add(bySystemTrust);

        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => other.GetAsync(new Uri($"https://127.0.0.1:{port}/health")));
        var untrusted = await Assert.ThrowsAsync<HttpRequestException>(() => bySystemTrust.GetAsync(new Uri($"https://127.0.0.1:{port}/health")));

        Assert.IsType<AuthenticationException>(refused.InnerException);
        Assert.IsType<AuthenticationException>(untrusted.InnerException);
    }

    // SECURITY INVARIANT: the daemon listens where it says and nowhere else. The server would read more
    // listeners from its settings; it is given none to read.
    [Fact]
    public async Task No_setting_adds_a_way_in()
    {
        var port = AFreePort();
        var added = AFreePort();
        var daemon = ADaemon(port, asked =>
        {
            asked.Settings["Kestrel:Endpoints:Plain:Url"] = $"http://127.0.0.1:{added}";
            asked.Settings["urls"] = $"http://127.0.0.1:{added}";
        });
        daemon.StartServer();

        var listening = daemon.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;

        // One way in, which the server names by this Mac's loopback name: both loopback addresses, over TLS.
        Assert.Equal([$"https://localhost:{port}"], listening);
        using var probe = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() => probe.ConnectAsync(IPAddress.Loopback, added));
    }

    [Fact]
    public void A_daemon_with_no_identity_does_not_start_and_says_that_nothing_turns_tls_off()
    {
        var daemon = ADaemon(AFreePort(), asked =>
        {
            asked.Settings["Transport:Certificate"] = string.Empty;
            asked.Settings["Transport:Key"] = string.Empty;
        });

        var refused = Assert.ThrowsAny<Exception>(daemon.StartServer);

        var said = Assert.IsType<OptionsValidationException>(refused.GetBaseException());
        Assert.Contains(said.Failures, failure => failure.Contains("No certificate is named", StringComparison.Ordinal) && failure.Contains("no setting turns that off", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: the daemon serves only with a certificate of its own kind. One that is wider, here
    // the dashboard's, which answers to another name, stops it.
    [Fact]
    public void A_daemon_given_a_certificate_of_another_kind_does_not_start()
    {
        var dashboards = AnIdentity(CertificateScope.Dashboard, "dashboard");
        var daemon = ADaemon(AFreePort(), asked =>
        {
            asked.Settings["Transport:Certificate"] = dashboards + ".crt";
            asked.Settings["Transport:Key"] = dashboards + ".key";
        });

        var refused = Assert.ThrowsAny<Exception>(daemon.StartServer);

        var said = Assert.IsType<OptionsValidationException>(refused.GetBaseException());
        Assert.Contains(said.Failures, failure => failure.Contains("may answer to localhost, 127.0.0.1, ::1 and nothing else", StringComparison.Ordinal));
    }

    // A clock that is wrong at start must not keep the daemon down: a certificate that only ran out is served
    // with, and a client that binds by key is still let in.
    [Fact]
    public async Task A_daemon_whose_certificate_ran_out_still_serves_a_client_that_holds_its_key()
    {
        var old = AnIdentity(CertificateScope.Daemon, "old", DateTimeOffset.UtcNow.AddDays(-6 * 365));
        var port = AFreePort();
        var daemon = ADaemon(port, asked =>
        {
            asked.Settings["Transport:Certificate"] = old + ".crt";
            asked.Settings["Transport:Key"] = old + ".key";
        });
        daemon.StartServer();

        using var answered = await BoundTo(old + ".crt").GetAsync(new Uri($"https://127.0.0.1:{port}/health"));

        Assert.Equal(HttpStatusCode.OK, answered.StatusCode);
    }
}
