using System.Net;
using System.Text;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>Plays the controller: records each request and answers with a canned response.</summary>
internal sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<(HttpMethod Method, string Target, string? Body)> Requests { get; } = [];

    /// <summary>The Authorization header of each request, or null when it carried none.</summary>
    public List<string?> Authorizations { get; } = [];

    public static StubHandler Json(HttpStatusCode status, string json) => new(_ => new HttpResponseMessage(status)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json"),
    });

    public static StubHandler Status(HttpStatusCode status) => new(_ => new HttpResponseMessage(status));

    public static StubHandler Throws(Exception exception) => new(_ => throw exception);

    public MihomoApiClient CreateClient() => new(new HttpClient(this) { BaseAddress = new Uri("http://127.0.0.1:9090/") });

    /// <summary>A gateway whose exposure probe finds nothing listening, so tests of the status calls stay focused.</summary>
    public MihomoEngineGateway CreateGateway() => new(CreateClient(), Throws(new HttpRequestException("refused")).CreateProbe());

    /// <summary>A probe that sends its unauthenticated requests to this handler.</summary>
    public MihomoControllerProbe CreateProbe(string controller = "http://127.0.0.1:9090", params string[] watched)
    {
        var options = new MihomoOptions { Controller = controller };
        options.WatchedTcpControllers.Clear();
        foreach (var address in watched)
        {
            options.WatchedTcpControllers.Add(address);
        }

        return new MihomoControllerProbe(new HttpClient(this), Microsoft.Extensions.Options.Options.Create(options));
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);

        // AbsoluteUri keeps percent-encoding, which is exactly what must be asserted.
        Requests.Add((request.Method, request.RequestUri!.AbsoluteUri, body));
        Authorizations.Add(request.Headers.Authorization?.ToString());
        return respond(request);
    }
}
