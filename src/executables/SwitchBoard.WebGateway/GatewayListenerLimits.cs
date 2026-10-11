using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace SwitchBoard.WebGateway;

/// <summary>
/// How much the gateway's listener takes at once, and how long it waits. It serves one person's browser on the
/// same Mac, so every number here is small.
/// </summary>
// SECURITY INVARIANT: what arrives is bounded before anything reads it: how many connections are open at once,
// how long one may stay open with nothing on it or take over its headers, and how many headers there are and
// how large. Without these a page, or any process on this Mac, could hold connections open until the gateway
// had no descriptor left, and each one it passed on would cost the daemon one as well.
internal static class GatewayListenerLimits
{
    /// <summary>
    /// A browser opens six connections to one address at most, and a tab of the dashboard asks for five things
    /// at once. Thirty-two is five tabs at their busiest and a tool beside them. Past it a connection is closed
    /// as soon as it is accepted. It is also the most the gateway ever asks of the daemon at once: one
    /// connection there for each request it is passing on.
    /// </summary>
    public const int MaxConcurrentConnections = 32;

    /// <summary>Neither the dashboard's files nor the API change protocol on a connection, so no connection may.</summary>
    public const int MaxConcurrentUpgradedConnections = 0;

    /// <summary>A browser sends some twenty headers. Fifty is room for its extensions and no more.</summary>
    public const int MaxRequestHeaderCount = 50;

    /// <summary>
    /// A browser's own headers come to one or two thousand bytes. It also sends this address every cookie that
    /// any other program on this Mac set for the same host name, whatever its port, and those are what the rest
    /// is for: a smaller bound would shut a person out of the dashboard over something another tool did.
    /// </summary>
    public const int MaxRequestHeadersTotalBytes = 16 * 1024;

    /// <summary>
    /// The dashboard asks again every five seconds, so a connection in use is never idle this long. One that is
    /// gives its place back within half a minute.
    /// </summary>
    public static readonly TimeSpan KeepAliveTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// On loopback the headers of a request arrive in one piece. Five seconds is as long as a connection that
    /// sends nothing, or one byte at a time, keeps its place.
    /// </summary>
    public static readonly TimeSpan RequestHeadersTimeout = TimeSpan.FromSeconds(5);

    public static void Apply(KestrelServerLimits limits)
    {
        limits.MaxConcurrentConnections = MaxConcurrentConnections;
        limits.MaxConcurrentUpgradedConnections = MaxConcurrentUpgradedConnections;
        limits.MaxRequestBodySize = WebGatewayOptions.MaxRequestBodyBytes;
        limits.MaxRequestHeaderCount = MaxRequestHeaderCount;
        limits.MaxRequestHeadersTotalSize = MaxRequestHeadersTotalBytes;
        limits.KeepAliveTimeout = KeepAliveTimeout;
        limits.RequestHeadersTimeout = RequestHeadersTimeout;
    }
}
