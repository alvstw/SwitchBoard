using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// How much the API's listener takes at once, and how long it waits. The API is for one person's Mac: the web
/// gateway and a few tools on the same machine are all that ever call it, so every number here is small.
/// </summary>
// SECURITY INVARIANT: what arrives is bounded before anything reads it: how many connections are open at once,
// how long one may stay open with nothing on it or take over its headers, and how many headers there are and
// how large. Without these any process on this Mac could hold connections open until the daemon had no
// descriptor left for its store or for the engine.
internal static class ApiListenerLimits
{
    /// <summary>
    /// The web gateway has one connection for each request it is passing on, and it takes thirty-two at most.
    /// Twice that leaves as many again for tools that call the API directly while the gateway is at its
    /// fullest. Past it a connection is closed as soon as it is accepted.
    /// </summary>
    public const int MaxConcurrentConnections = 64;

    /// <summary>The API has nothing that changes protocol on a connection, so no connection may.</summary>
    public const int MaxConcurrentUpgradedConnections = 0;

    /// <summary>Every request the API defines is a few hundred bytes. A body larger than this is not read.</summary>
    public const long MaxRequestBodyBytes = 64 * 1024;

    /// <summary>
    /// A request line, a token of under a hundred bytes, and what a browser or a client library adds come to
    /// some twenty headers. Fifty is room for a browser's extensions and no more.
    /// </summary>
    public const int MaxRequestHeaderCount = 50;

    /// <summary>
    /// Those headers come to one or two thousand bytes. The gateway passes no cookie on, so nothing that reaches
    /// the API is ever large.
    /// </summary>
    public const int MaxRequestHeadersTotalBytes = 8 * 1024;

    /// <summary>
    /// The dashboard asks again every five seconds, so a connection in use is never idle this long. One that is
    /// gives its place back within half a minute. The web gateway lets go of an idle connection sooner than
    /// this, so that the daemon never closes one the gateway is about to use.
    /// </summary>
    public static readonly TimeSpan KeepAliveTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// On loopback the headers of a request arrive in one piece. Five seconds is for a person typing one by
    /// hand, and it is as long as a connection that sends nothing, or one byte at a time, keeps its place.
    /// </summary>
    public static readonly TimeSpan RequestHeadersTimeout = TimeSpan.FromSeconds(5);

    public static void Apply(KestrelServerLimits limits)
    {
        limits.MaxConcurrentConnections = MaxConcurrentConnections;
        limits.MaxConcurrentUpgradedConnections = MaxConcurrentUpgradedConnections;
        limits.MaxRequestBodySize = MaxRequestBodyBytes;
        limits.MaxRequestHeaderCount = MaxRequestHeaderCount;
        limits.MaxRequestHeadersTotalSize = MaxRequestHeadersTotalBytes;
        limits.KeepAliveTimeout = KeepAliveTimeout;
        limits.RequestHeadersTimeout = RequestHeadersTimeout;
    }
}
