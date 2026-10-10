namespace SwitchBoard.WebGateway;

public enum GatewayVerdict
{
    /// <summary>One of the dashboard's own files, if it exists.</summary>
    Asset,

    /// <summary>A call to the daemon's API, to be passed on as it is.</summary>
    Api,

    /// <summary>Neither the dashboard's files nor the API take this method.</summary>
    MethodNotAllowed,

    /// <summary>The call came from a page that is not the dashboard.</summary>
    CrossOrigin,

    /// <summary>The call carries a body whose length is not stated or is more than the API ever needs.</summary>
    BodyRefused,
}

/// <summary>
/// Decides what the gateway does with one request. There are exactly two things behind it: the dashboard's
/// files, and the daemon's API. Everything it passes on, the daemon authenticates and authorises itself; the
/// gateway holds no token and vouches for nobody.
/// </summary>
public static class GatewayRequestGate
{
    private const string Health = "/health";
    private const string ApiPrefix = "/v1/";

    private static readonly string[] ApiMethods = ["GET", "HEAD", "PUT", "POST", "DELETE", "PATCH"];

    public static GatewayVerdict Decide(
        string method,
        string path,
        string scheme,
        string host,
        string? origin,
        string? fetchSite,
        long? contentLength,
        bool chunked)
    {
        // SECURITY INVARIANT: only the API's own routes are passed on. The daemon's API reference, its OpenAPI
        // document, and anything it may serve in future outside /v1 are not reachable through the gateway.
        var api = path == Health || path.StartsWith(ApiPrefix, StringComparison.Ordinal);
        if (!api)
        {
            return HttpMethods.IsGet(method) || HttpMethods.IsHead(method) ? GatewayVerdict.Asset : GatewayVerdict.MethodNotAllowed;
        }

        // OPTIONS is not among them: a cross-origin preflight is never answered, so no other page can ever be
        // told it may send a token here.
        if (!ApiMethods.Contains(method, StringComparer.OrdinalIgnoreCase))
        {
            return GatewayVerdict.MethodNotAllowed;
        }

        if (IsCrossOrigin(scheme, host, origin, fetchSite))
        {
            return GatewayVerdict.CrossOrigin;
        }

        return chunked || contentLength > WebGatewayOptions.MaxRequestBodyBytes ? GatewayVerdict.BodyRefused : GatewayVerdict.Api;
    }

    // SECURITY INVARIANT: the API is for the dashboard this gateway serves and for tools that are not browsers.
    // A browser says where a request comes from; when it says "another page", including another port on this
    // machine, the request stops here, whatever it carries.
    private static bool IsCrossOrigin(string scheme, string host, string? origin, string? fetchSite)
    {
        if (!string.IsNullOrEmpty(origin) && !string.Equals(origin, $"{scheme}://{host}", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return !string.IsNullOrEmpty(fetchSite)
            && !string.Equals(fetchSite, "same-origin", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(fetchSite, "none", StringComparison.OrdinalIgnoreCase);
    }
}
