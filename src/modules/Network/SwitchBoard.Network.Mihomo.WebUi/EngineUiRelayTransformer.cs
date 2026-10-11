using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Yarp.ReverseProxy.Forwarder;

namespace SwitchBoard.Network.Mihomo.WebUi;

/// <summary>Rewrites a relayed request and its response so that nothing of the gateway's own access control reaches the engine, and nothing of the engine's reaches the browser.</summary>
internal sealed class EngineUiRelayTransformer(string? engineSecret) : HttpTransformer
{
    private const string TokenParameter = "token";

    public override async ValueTask TransformRequestAsync(
        HttpContext httpContext,
        HttpRequestMessage proxyRequest,
        string destinationPrefix,
        CancellationToken cancellationToken)
    {
        await base.TransformRequestAsync(httpContext, proxyRequest, destinationPrefix, cancellationToken);

        // SECURITY INVARIANT: the engine UI's secret stops here. The engine is given its own secret if it has
        // one, and never sees the one the browser presented, in a header or in the query string.
        var query = new QueryBuilder(
            httpContext.Request.Query
                .Where(parameter => !string.Equals(parameter.Key, TokenParameter, StringComparison.OrdinalIgnoreCase))
                .SelectMany(parameter => parameter.Value.Select(value => KeyValuePair.Create(parameter.Key, value ?? string.Empty))));

        proxyRequest.RequestUri = RequestUtilities.MakeDestinationAddress(
            destinationPrefix,
            httpContext.Request.Path,
            query.ToQueryString());

        proxyRequest.Headers.Authorization = engineSecret is null ? null : new AuthenticationHeaderValue("Bearer", engineSecret);
        proxyRequest.Headers.Host = null;
        proxyRequest.Headers.Remove("Cookie");

        // Without an Origin the engine applies none of its cross-origin rules; the gateway decides who may call.
        proxyRequest.Headers.Remove("Origin");
    }

    public override async ValueTask<bool> TransformResponseAsync(
        HttpContext httpContext,
        HttpResponseMessage? proxyResponse,
        CancellationToken cancellationToken)
    {
        var copied = await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken);

        // The engine answers every origin with permission to read. The engine UI is served from the gateway's
        // own origin and needs none, so those headers are not passed on.
        // Nor is whatever the engine says about its own server software.
        foreach (var header in httpContext.Response.Headers.Keys.Where(IsWithheld).ToList())
        {
            httpContext.Response.Headers.Remove(header);
        }

        return copied;
    }

    private static bool IsWithheld(string name) =>
        name.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Server", StringComparison.OrdinalIgnoreCase);
}
