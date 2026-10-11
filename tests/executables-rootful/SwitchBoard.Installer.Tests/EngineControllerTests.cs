using System.Net;
using System.Net.Sockets;
using System.Text;
using SwitchBoard.Installer.Engine;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The questions the installer really asks over HTTP, answered here by listeners that exist only for the test.
/// No engine is involved.
/// </summary>
public sealed class EngineControllerTests : IDisposable
{
    private const string Secret = "controller-secret";

    private readonly HttpEngineController _controller = new();
    private readonly HttpListener _listener = new();
    private readonly int _port = FreePort();
    private readonly string _directory = Directory.CreateTempSubdirectory("sb-").FullName;
    private readonly List<string> _authorizations = [];

    public EngineControllerTests()
    {
        _listener.Prefixes.Add($"http://127.0.0.1:{_port}/");
    }

    public void Dispose()
    {
        _listener.Close();
        Directory.Delete(_directory, recursive: true);
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>Answers like an engine controller that demands a secret, or does not when it is null.</summary>
    private void Serve(string? secret)
    {
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try
                {
                    context = await _listener.GetContextAsync();
                }
                catch (Exception exception) when (exception is HttpListenerException or ObjectDisposedException)
                {
                    return;
                }

                var authorization = context.Request.Headers["Authorization"];
                lock (_authorizations)
                {
                    _authorizations.Add(authorization ?? "(none)");
                }

                var path = context.Request.Url!.AbsolutePath;
                var (status, body) = secret is not null && authorization != "Bearer " + secret ? (401, """{"message":"Unauthorized"}""")
                    : path == "/version" ? (200, """{"meta":true,"version":"v1.19.31"}""")
                    : path == "/configs" ? (200, """{"mixed-port":7890,"mode":"rule"}""")
                    : path == "/health" ? (200, """{"status":"ok"}""")
                    : (404, "{}");

                context.Response.StatusCode = status;
                await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(body));
                context.Response.Close();
            }
        });
    }

    [Theory]
    [InlineData("127.0.0.1:9090", "http://127.0.0.1:9090/")]
    [InlineData(":9090", "http://127.0.0.1:9090/")]
    [InlineData("0.0.0.0:9090", "http://127.0.0.1:9090/")]
    [InlineData("[::]:9090", "http://127.0.0.1:9090/")]
    [InlineData("localhost:9097", "http://127.0.0.1:9097/")]
    [InlineData("192.168.1.20:9090", "http://192.168.1.20:9090/")]
    [InlineData("[::1]:9090", "http://[::1]:9090/")]
    public void An_address_as_a_configuration_writes_it_becomes_where_to_ask_on_this_machine(string address, string expected)
    {
        Assert.Equal(new Uri(expected), HttpEngineController.ToBaseUri(address));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1:")]
    [InlineData("127.0.0.1:http")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:70000")]
    [InlineData("127.0.0.1:-1")]
    [InlineData("")]
    public void An_address_without_a_readable_port_is_not_one(string address)
    {
        Assert.Null(HttpEngineController.PortOf(address));
        Assert.Null(HttpEngineController.ToBaseUri(address));
    }

    [Fact]
    public async Task An_open_controller_is_seen_as_open()
    {
        Serve(secret: null);

        Assert.Equal(ControllerAnswer.Open, await _controller.ProbeTcpAsync($"127.0.0.1:{_port}", CancellationToken.None));
    }

    // SECURITY INVARIANT: the probe asks as any local process could, without a secret.
    [Fact]
    public async Task A_controller_that_demands_a_secret_is_seen_as_such_and_is_never_offered_one()
    {
        Serve(Secret);

        Assert.Equal(ControllerAnswer.DemandsSecret, await _controller.ProbeTcpAsync($"0.0.0.0:{_port}", CancellationToken.None));
        Assert.Equal(["(none)"], _authorizations);
    }

    [Fact]
    public async Task An_address_where_nothing_listens_does_not_answer()
    {
        Assert.Equal(ControllerAnswer.None, await _controller.ProbeTcpAsync($"127.0.0.1:{_port}", CancellationToken.None));
        Assert.Null(await _controller.ReadConfigsOverTcpAsync($"127.0.0.1:{_port}", null, CancellationToken.None));
        Assert.False(await _controller.AcceptsConnectionsAsync(_port, CancellationToken.None));
    }

    [Fact]
    public async Task The_old_engines_settings_are_read_with_the_secret_it_demanded_and_not_without()
    {
        Serve(Secret);

        var reported = await _controller.ReadConfigsOverTcpAsync($"127.0.0.1:{_port}", Secret, CancellationToken.None);
        Assert.Equal(7890, reported!.Value.GetProperty("mixed-port").GetInt32());

        Assert.Null(await _controller.ReadConfigsOverTcpAsync($"127.0.0.1:{_port}", null, CancellationToken.None));
        Assert.Null(await _controller.ReadConfigsOverTcpAsync("127.0.0.1", Secret, CancellationToken.None));
    }

    // That a port takes a connection says that something listens there, and nothing about what. It is asked
    // of the engine's proxy port only. Whether the daemon or the web gateway is up is asked by its key:
    // ServiceCheckTests.
    [Fact]
    public async Task A_listening_port_is_recognised()
    {
        Serve(secret: null);

        Assert.True(await _controller.AcceptsConnectionsAsync(_port, CancellationToken.None));
    }

    [Fact]
    public async Task The_installed_engine_is_asked_over_its_unix_socket()
    {
        var path = Path.Combine(_directory, "e.sock");
        using var server = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        server.Bind(new UnixDomainSocketEndPoint(path));
        server.Listen();
        var served = Task.Run(async () =>
        {
            using var connection = await server.AcceptAsync();
            var buffer = new byte[4096];
            var request = new StringBuilder();
            while (!request.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                request.Append(Encoding.ASCII.GetString(buffer, 0, await connection.ReceiveAsync(buffer)));
            }

            const string Body = """{"mixed-port":7890,"tun":{"enable":true}}""";
            await connection.SendAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Body.Length}\r\nConnection: close\r\n\r\n{Body}"));
            return request.ToString();
        });

        var reported = await _controller.ReadConfigsOverSocketAsync(path, CancellationToken.None);

        Assert.True(reported!.Value.GetProperty("tun").GetProperty("enable").GetBoolean());
        var request = await served;
        Assert.StartsWith("GET /configs HTTP/1.1", request, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", request, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_socket_that_is_not_there_does_not_answer()
    {
        Assert.Null(await _controller.ReadConfigsOverSocketAsync(Path.Combine(_directory, "absent.sock"), CancellationToken.None));
    }
}
