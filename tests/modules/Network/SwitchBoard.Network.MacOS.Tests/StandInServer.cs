using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// Plays a page, or the engine's proxy port, on loopback and nowhere else. It is a small HTTP/1.1 server that
/// keeps a connection for as long as its client does, as a real one would, so that a test can tell a new
/// connection from one that was used again. It records every connection and the head of every request, and
/// answers what the test scripted.
/// </summary>
internal sealed class StandInServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Func<string, CancellationToken, Task<string?>> _answer;
    private readonly List<string> _requests = [];
    private readonly List<Task> _connections = [];
    private readonly Task _accepting;

    private StandInServer(Func<string, CancellationToken, Task<string?>> answer)
    {
        _answer = answer;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _accepting = AcceptAsync();
    }

    public int Port { get; }

    /// <summary>How many connections were made to it, whatever was sent on them.</summary>
    public int Connections
    {
        get
        {
            lock (_connections)
            {
                return _connections.Count;
            }
        }
    }

    /// <summary>The head of every request, in the order they arrived: the request line and the headers.</summary>
    public IReadOnlyList<string> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    public IReadOnlyList<string> RequestLines => [.. Requests.Select(RequestLine)];

    /// <summary>Answers every request itself with this status and no body: a page, or a proxy that passes nothing on.</summary>
    public static StandInServer Answering(int status, params string[] headers) =>
        new((_, _) => Task.FromResult<string?>(Head(status, headers)));

    /// <summary>Takes the connection and the request and never says a word.</summary>
    public static StandInServer Silent() => new(async (_, stop) =>
    {
        await Task.Delay(Timeout.Infinite, stop);
        return null;
    });

    /// <summary>Is there, and answers every request with this instead of HTTP.</summary>
    public static StandInServer Saying(string somethingElse) => new((_, _) => Task.FromResult<string?>(somethingElse));

    /// <summary>Reads the request and hangs up.</summary>
    public static StandInServer HangingUp() => new((_, _) => Task.FromResult<string?>(null));

    /// <summary>
    /// A proxy that passes each request on and hands back the head of what comes of it. It only ever passes on to
    /// loopback, whatever host the request names, so that no test can send anything off this machine through it.
    /// </summary>
    public static StandInServer PassingOn() => new(PassOnAsync);

    /// <summary>
    /// A port on loopback that nothing listens on, so that a connection to it is refused at once. It was taken
    /// and let go: a port that is held without being listened on does not refuse, it says nothing.
    /// </summary>
    public static int UnusedPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public string Url(string path = "/generate_204") => $"http://127.0.0.1:{Port}{path}";

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _accepting;

        Task[] connections;
        lock (_connections)
        {
            connections = [.. _connections];
        }

        await Task.WhenAll(connections);
        _listener.Dispose();
        _stop.Dispose();
    }

    private static string RequestLine(string head) => head[..head.IndexOf("\r\n", StringComparison.Ordinal)];

    private static string Head(int status, params string[] headers)
    {
        var head = new StringBuilder($"HTTP/1.1 {status} {(HttpStatusCode)status}\r\n");
        foreach (var header in headers)
        {
            head.Append(header).Append("\r\n");
        }

        if (!headers.Any(header => header.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)))
        {
            head.Append("Content-Length: 0\r\n");
        }

        return head.Append("\r\n").ToString();
    }

    private static async Task<string?> PassOnAsync(string head, CancellationToken cancellationToken)
    {
        var line = RequestLine(head);
        if (line.Split(' ') is not ["GET", var target, "HTTP/1.1"]
            || !Uri.TryCreate(target, UriKind.Absolute, out var page)
            || page.Scheme != Uri.UriSchemeHttp)
        {
            return Head(400);
        }

        try
        {
            using var onward = new TcpClient();
            await onward.ConnectAsync(IPAddress.Loopback, page.Port, cancellationToken);
            var stream = onward.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET {page.PathAndQuery} HTTP/1.1{head[line.Length..]}"), cancellationToken);
            return await ReadHeadAsync(stream, cancellationToken) ?? Head(502);
        }
        catch (SocketException)
        {
            return Head(502);
        }
    }

    /// <summary>Reads up to the empty line that ends a head. Null when the other end hung up first.</summary>
    private static async Task<string?> ReadHeadAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        var head = new StringBuilder();
        var buffer = new byte[4096];
        while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            var count = await stream.ReadAsync(buffer, cancellationToken);
            if (count == 0)
            {
                return null;
            }

            head.Append(Encoding.ASCII.GetString(buffer, 0, count));
        }

        return head.ToString();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var connection = await _listener.AcceptTcpClientAsync(_stop.Token);
                lock (_connections)
                {
                    _connections.Add(ServeAsync(connection));
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException) when (_stop.IsCancellationRequested)
        {
        }
    }

    private async Task ServeAsync(TcpClient connection)
    {
        using (connection)
        {
            try
            {
                var stream = connection.GetStream();
                while (await ReadHeadAsync(stream, _stop.Token) is { } head)
                {
                    lock (_requests)
                    {
                        _requests.Add(head);
                    }

                    if (await _answer(head, _stop.Token) is not { } reply)
                    {
                        return;
                    }

                    await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), _stop.Token);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
        }
    }
}
