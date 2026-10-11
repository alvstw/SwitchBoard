using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SwitchBoard.Transport;

namespace SwitchBoard.WebGateway.Tests;

internal sealed record SeenRequest(string Method, string Target, IReadOnlyDictionary<string, string> Headers, string Body);

/// <summary>
/// Stands in for the daemon: a real listener on loopback that writes down everything it is asked. It serves
/// over TLS with whatever identity it is given, the daemon's own or another's, or in the plain when given none.
/// </summary>
internal sealed class FakeDaemon : IAsyncDisposable
{
    private readonly WebApplication _application;

    private System.Security.Cryptography.X509Certificates.X509Certificate2? _certificate;

    private FakeDaemon(WebApplication application) => _application = application;

    public List<SeenRequest> Seen { get; } = [];

    public int Port { get; private set; }

    public static async Task<FakeDaemon> StartAsync(TransportIdentity? identity)
    {
        var certificate = identity?.ForServing();
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelCore().UseKestrelHttpsConfiguration().ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            if (certificate is not null)
            {
                listen.UseHttps(certificate);
            }
        }));

        var application = builder.Build();
        var daemon = new FakeDaemon(application) { _certificate = certificate };
        application.Run(daemon.AnswerAsync);

        await application.StartAsync();
        var address = application.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        daemon.Port = new Uri(address).Port;
        return daemon;
    }

    public async ValueTask DisposeAsync()
    {
        await _application.DisposeAsync();
        _certificate?.Dispose();
    }

    public Task StopAsync() => _application.StopAsync();

    private async Task AnswerAsync(HttpContext context)
    {
        using var reader = new StreamReader(context.Request.Body);
        var body = await reader.ReadToEndAsync();
        lock (Seen)
        {
            Seen.Add(new SeenRequest(
                context.Request.Method,
                context.Request.Path + context.Request.QueryString,
                context.Request.Headers.ToDictionary(header => header.Key, header => header.Value.ToString(), StringComparer.OrdinalIgnoreCase),
                body));
        }

        var response = context.Response;
        switch (context.Request.Path.Value)
        {
            case "/v1/network/engine":
                // Things a daemon should never send, to see that they are not passed back if it ever did.
                response.Headers.Server = "fake-daemon";
                response.Headers.SetCookie = "session=abc";
                response.Headers.AccessControlAllowOrigin = "*";
                response.Headers.AccessControlAllowHeaders = "Authorization";
                await response.WriteAsJsonAsync(new { version = "v1.19.31", mode = "Rule" });
                break;

            case "/v1/refused":
                response.StatusCode = StatusCodes.Status401Unauthorized;
                response.Headers.WWWAuthenticate = "Bearer";
                break;

            case "/v1/conflict":
                response.StatusCode = StatusCodes.Status409Conflict;
                response.ContentType = "application/problem+json";
                await response.WriteAsync("""{"title":"The request is not allowed in the current state.","detail":"refused","status":409}""");
                break;

            default:
                await response.WriteAsJsonAsync(new { status = "Healthy" });
                break;
        }
    }
}
