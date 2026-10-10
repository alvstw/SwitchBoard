using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using SwitchBoard.Domain.Engine;

namespace SwitchBoard.Engine.Mihomo.WebUi;

internal enum EngineUiVerdict
{
    /// <summary>Relay the request to the engine.</summary>
    Forward,

    /// <summary>The request was not addressed to this machine by a loopback name.</summary>
    BadHost,

    /// <summary>The request did not present the engine UI's secret.</summary>
    Unauthorized,

    /// <summary>The request asks the engine for something the gateway never relays.</summary>
    Forbidden,
}

/// <summary>
/// Decides what the engine UI gateway does with one request. The engine's web UI is a full client of the
/// engine's controller, so the gateway relays the controller's own protocol; this is where that relay is kept
/// from becoming a way to do anything at all to a root process.
/// </summary>
internal static class EngineUiRequestGate
{
    private const string UiPrefix = "/ui";
    private static readonly string[] LoopbackHosts = ["localhost", "127.0.0.1", "[::1]", "::1"];

    public static EngineUiVerdict Decide(
        EngineUiAccess access,
        DateTimeOffset now,
        string method,
        string path,
        string? host,
        string? authorization,
        string? tokenQuery,
        bool isUpgrade)
    {
        // SECURITY INVARIANT: only requests addressed to a loopback name are served. A web page elsewhere that
        // points its own host name at this machine cannot use the browser to reach the gateway.
        if (host is null || !LoopbackHosts.Contains(host, StringComparer.OrdinalIgnoreCase))
        {
            return EngineUiVerdict.BadHost;
        }

        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var isRead = HttpMethods.IsGet(method) || HttpMethods.IsHead(method);

        // The engine UI's own files are public assets, and a browser cannot send a secret when it first asks for
        // them. They are served only while the gateway is open, which is the only time anything is listening.
        var isUi = path.Equals(UiPrefix, StringComparison.Ordinal) || path.StartsWith(UiPrefix + "/", StringComparison.Ordinal);
        if (isUi)
        {
            return isRead && access.IsOpenAt(now) ? EngineUiVerdict.Forward : EngineUiVerdict.Forbidden;
        }

        // SECURITY INVARIANT: everything else needs the secret of the current grant. Browsers cannot set a header
        // on a WebSocket, so an upgrade request, and only an upgrade request, may carry it in the query string,
        // exactly as the engine's own controller accepts it.
        var presented = BearerToken(authorization) ?? (isUpgrade ? tokenQuery : null);
        if (!access.Admits(presented, now))
        {
            return EngineUiVerdict.Unauthorized;
        }

        return IsRelayed(method, isRead, segments) ? EngineUiVerdict.Forward : EngineUiVerdict.Forbidden;
    }

    // SECURITY INVARIANT: the gateway relays reads and a short list of runtime changes. It never relays the calls
    // that replace the engine's binary, re-execute it, load configuration, write to its store, or expose its
    // profiler, whatever secret the request carries.
    private static bool IsRelayed(string method, bool isRead, string[] segments)
    {
        if (segments is ["debug", ..])
        {
            return false;
        }

        if (isRead)
        {
            return true;
        }

        return (method.ToUpperInvariant(), segments) switch
        {
            // Select a member, or clear a pin.
            ("PUT" or "DELETE", ["proxies", _]) => true,

            // Runtime settings such as the routing mode. They are not stored and are gone after a restart.
            ("PATCH", ["configs"]) => true,

            // Close one connection or all of them.
            ("DELETE", ["connections"] or ["connections", _]) => true,

            // Flush a cache.
            ("POST", ["cache", "fakeip" or "dns", "flush"]) => true,
            _ => false,
        };
    }

    private static string? BearerToken(string? authorization) =>
        AuthenticationHeaderValue.TryParse(authorization, out var header)
        && string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
        && !string.IsNullOrWhiteSpace(header.Parameter)
            ? header.Parameter
            : null;
}
