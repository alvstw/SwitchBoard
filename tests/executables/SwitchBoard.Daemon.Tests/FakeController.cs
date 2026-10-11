using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// A stand-in for the engine's controller that listens on a real Unix socket and speaks enough of its protocol,
/// including a WebSocket stream, to exercise the engine UI gateway end to end. It records everything it is asked.
/// </summary>
internal sealed class FakeController : IAsyncDisposable
{
    // Kept short on purpose: a Unix socket path is limited to about a hundred bytes on macOS.
    private readonly string _directory = Path.Combine("/tmp", "sb-" + Guid.NewGuid().ToString("N")[..10]);
    private WebApplication? _application;

    public string SocketPath => Path.Combine(_directory, "mihomo.sock");

    public ConcurrentQueue<(string Method, string PathAndQuery, string? Authorization, string? Origin)> Requests { get; } = [];

    /// <summary>The body of every request that had one, byte for byte, in the order they arrived.</summary>
    public ConcurrentQueue<(string Method, string Path, byte[] Body, long? DeclaredLength)> Bodies { get; } = [];

    public static async Task<FakeController> StartAsync()
    {
        var controller = new FakeController();
        Directory.CreateDirectory(controller._directory);

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();

        // The test directory also holds the daemon's settings file, whose host allowlist is the daemon's, not the
        // engine's: the real engine accepts any host name.
        builder.Configuration["AllowedHosts"] = "*";
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.ListenUnixSocket(controller.SocketPath));

        var application = builder.Build();
        application.UseWebSockets();
        application.Use(async (context, next) =>
        {
            var request = context.Request;
            controller.Requests.Enqueue((
                request.Method,
                request.Path + request.QueryString,
                request.Headers.Authorization.Count == 0 ? null : request.Headers.Authorization.ToString(),
                request.Headers.Origin.Count == 0 ? null : request.Headers.Origin.ToString()));

            if (request.ContentLength > 0 || request.Headers.TransferEncoding.Count > 0)
            {
                using var body = new MemoryStream();
                await request.Body.CopyToAsync(body, context.RequestAborted);
                controller.Bodies.Enqueue((request.Method, request.Path, body.ToArray(), request.ContentLength));
            }

            // The real engine answers every origin with permission to read.
            context.Response.Headers.AccessControlAllowOrigin = "*";
            await next(context);
        });

        application.MapGet("/version", () => Results.Json(new { meta = true, version = "1.19.31" }));
        application.MapGet("/ui/index.html", () => Results.Content("<html>engine ui</html>", "text/html"));

        // A page of the engine UI that says for itself who may frame it, and under what policy it runs.
        application.MapGet("/ui/says-so-itself.html", (HttpContext context) =>
        {
            context.Response.Headers.XFrameOptions = "ALLOWALL";
            context.Response.Headers.ContentSecurityPolicy = "default-src 'self'";
            return Results.Content("<html>engine ui</html>", "text/html");
        });
        application.MapPut("/proxies/{name}", () => Results.NoContent());
        application.MapPatch("/configs", () => Results.NoContent());
        application.Map("/traffic", async context =>
        {
            if (!context.WebSockets.IsWebSocketRequest)
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            using var socket = await context.WebSockets.AcceptWebSocketAsync();
            var frame = Encoding.UTF8.GetBytes("""{"up":1,"down":2}""");
            await socket.SendAsync(frame, WebSocketMessageType.Text, endOfMessage: true, context.RequestAborted);
            await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, context.RequestAborted);
        });

        // Anything else that reaches the engine is answered, so a test that expects it to be blocked fails loudly.
        application.MapFallback(() => Results.Ok(new { reached = "engine" }));

        await application.StartAsync();
        controller._application = application;
        return controller;
    }

    public async ValueTask DisposeAsync()
    {
        if (_application is not null)
        {
            await _application.StopAsync();
            await _application.DisposeAsync();
        }

        Directory.Delete(_directory, recursive: true);
    }
}
