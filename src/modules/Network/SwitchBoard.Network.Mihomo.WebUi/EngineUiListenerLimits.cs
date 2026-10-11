using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace SwitchBoard.Network.Mihomo.WebUi;

/// <summary>
/// How much the gateway's listener takes at once, and how long it waits. It exists only while someone has the
/// engine UI open in a browser on the same Mac, so every number here is small.
/// </summary>
// SECURITY INVARIANT: what arrives is bounded before anything reads it: how many connections are open at once,
// how many of them are streams, how long one may stay open with nothing on it or take over its headers, and
// how many headers there are and how large. The listener is inside the daemon, and each request it relays
// holds a connection to the engine as well: without these, whoever can reach the port while it is open could
// leave the daemon without a descriptor for its store or for the engine.
internal static class EngineUiListenerLimits
{
    /// <summary>
    /// A browser opens six connections to one address at most. Thirty-two is five tabs of the engine UI at
    /// their busiest. Past it a connection is closed as soon as it is accepted.
    /// </summary>
    public const int MaxConcurrentConnections = 32;

    /// <summary>
    /// The engine UI watches four or five things as they change, traffic, memory, connections, and the engine's
    /// log, each on a stream of its own. Sixteen is three tabs of it. A stream is not counted among the
    /// connections above, so this is its own bound.
    /// </summary>
    public const int MaxConcurrentUpgradedConnections = 16;

    /// <summary>
    /// The only bodies that are relayed select one proxy by its name, or change the routing mode. A proxy's
    /// name is a few hundred bytes at most, and a change of mode is bounded again, more tightly, where it is
    /// read.
    /// </summary>
    public const long MaxRequestBodyBytes = 16 * 1024;

    /// <summary>A browser sends some twenty headers. Fifty is room for its extensions and no more.</summary>
    public const int MaxRequestHeaderCount = 50;

    /// <summary>
    /// A browser's own headers come to one or two thousand bytes. It also sends this address every cookie that
    /// any other program on this Mac set for the same host name, whatever its port, and those are what the rest
    /// is for.
    /// </summary>
    public const int MaxRequestHeadersTotalBytes = 16 * 1024;

    /// <summary>
    /// The engine UI asks again every few seconds while it is shown. A connection with nothing on it for half
    /// a minute gives its place back.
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
        limits.MaxRequestBodySize = MaxRequestBodyBytes;
        limits.MaxRequestHeaderCount = MaxRequestHeaderCount;
        limits.MaxRequestHeadersTotalSize = MaxRequestHeadersTotalBytes;
        limits.KeepAliveTimeout = KeepAliveTimeout;
        limits.RequestHeadersTimeout = RequestHeadersTimeout;
    }
}
