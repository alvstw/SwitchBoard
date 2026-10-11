using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// Plays the engine's controller on a Unix domain socket of the test's own, so that the adapter can be driven
/// as a host composes it: the registered client, its real handler, and a real connection. It answers each path
/// as a test scripts it, and can answer with more than it may, without saying how much, or not to the end.
/// </summary>
internal sealed class StandInController : IAsyncDisposable
{
    // Kept short on purpose: a Unix socket path is limited to about a hundred bytes on macOS.
    private readonly string _directory = Path.Combine("/tmp", "sb-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly CancellationTokenSource _stop = new();
    private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    private readonly Func<string, Answer> _answer;
    private readonly List<Task> _connections = [];
    private readonly Task _accepting;

    public StandInController(Func<string, Answer> answer)
    {
        _answer = answer;
        Directory.CreateDirectory(_directory);
        _listener.Bind(new UnixDomainSocketEndPoint(SocketPath));
        _listener.Listen();
        _accepting = AcceptAsync();
    }

    private string SocketPath => Path.Combine(_directory, "mihomo.sock");

    /// <summary>One answer: a body of a size, sent with or without its length, whole or only up to a point.</summary>
    /// <param name="Body">The first bytes of the body. The rest, up to <paramref name="Length"/>, is spaces, which JSON allows anywhere.</param>
    /// <param name="Length">How long the body is. Null for as long as <paramref name="Body"/>.</param>
    /// <param name="Declared">Whether the answer says how long its body is. Without it the body is sent in chunks.</param>
    /// <param name="StopsAfter">When set, the body is sent this far and then nothing more comes, and the connection stays open.</param>
    public sealed record Answer(string Body, long? Length = null, bool Declared = true, long? StopsAfter = null, string Status = "200 OK");

    /// <summary>The adapter as a host registers it, pointed at this controller.</summary>
    public ServiceProvider Compose(int timeoutSeconds = 5)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Mihomo:Controller"] = "unix:" + SocketPath,
            ["Mihomo:TimeoutSeconds"] = timeoutSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
        return new ServiceCollection()
            .AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(settings).Build())
            .AddLogging()
            .AddMihomoEngine()
            .BuildServiceProvider();
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Dispose();
        await _accepting;
        Task[] connections;
        lock (_connections)
        {
            connections = [.. _connections];
        }

        await Task.WhenAll(connections);
        _stop.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var connection = await _listener.AcceptAsync(_stop.Token);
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

    /// <summary>One request on one connection, answered and closed, unless the answer is one that stops.</summary>
    private async Task ServeAsync(Socket connection)
    {
        using (connection)
        {
            try
            {
                var head = await ReadHeadAsync(connection);
                var path = head.Split(' ') is [_, var asked, ..] ? asked : string.Empty;
                var answer = _answer(path);
                var length = answer.Length ?? Encoding.UTF8.GetByteCount(answer.Body);
                var framing = answer.Declared ? $"Content-Length: {length}" : "Transfer-Encoding: chunked";
                await connection.SendAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {answer.Status}\r\nContent-Type: application/json\r\n{framing}\r\nConnection: close\r\n\r\n"), _stop.Token);

                var sent = 0L;
                var first = Encoding.UTF8.GetBytes(answer.Body);
                var spaces = Encoding.ASCII.GetBytes(new string(' ', 64 * 1024));
                var upTo = Math.Min(length, answer.StopsAfter ?? length);
                while (sent < upTo)
                {
                    var from = sent < first.Length ? first.AsMemory((int)sent) : spaces;
                    var part = from[..(int)Math.Min(from.Length, upTo - sent)];
                    if (!answer.Declared)
                    {
                        await connection.SendAsync(Encoding.ASCII.GetBytes($"{part.Length:x}\r\n"), _stop.Token);
                    }

                    await connection.SendAsync(part, _stop.Token);
                    if (!answer.Declared)
                    {
                        await connection.SendAsync("\r\n"u8.ToArray(), _stop.Token);
                    }

                    sent += part.Length;
                }

                if (answer.StopsAfter is not null)
                {
                    // Nothing more comes. The connection is held until the test is over, as a controller that hangs holds it.
                    await Task.Delay(Timeout.InfiniteTimeSpan, _stop.Token);
                }

                if (!answer.Declared)
                {
                    await connection.SendAsync("0\r\n\r\n"u8.ToArray(), _stop.Token);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (SocketException)
            {
                // The client stopped reading: it had seen enough, which is what a test of a bound expects.
            }
        }
    }

    private async Task<string> ReadHeadAsync(Socket connection)
    {
        var buffer = new byte[8192];
        var received = new StringBuilder();
        while (!received.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
        {
            var count = await connection.ReceiveAsync(buffer, _stop.Token);
            if (count == 0)
            {
                break;
            }

            received.Append(Encoding.ASCII.GetString(buffer, 0, count));
        }

        return received.ToString();
    }
}
