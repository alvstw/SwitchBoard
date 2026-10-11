using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Mihomo.WebUi;

internal enum EngineUiVerdict
{
    /// <summary>Relay the request to the engine.</summary>
    Forward,

    /// <summary>
    /// The request changes the engine's running settings. Nothing about it is decided yet: it is relayed only
    /// if its body turns out to be an <see cref="EngineUiSettingsChange"/>, and refused if not.
    /// </summary>
    ForwardIfSettingsChangeIsAllowed,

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

        return Segments(path) is { } segments ? Relayed(method, isRead, segments) : EngineUiVerdict.Forbidden;
    }

    // The path is taken apart the way the engine's router takes it apart: every slash ends a segment, and none
    // is passed over. A path with an empty segment, two slashes together or one at the end, is not one the list
    // names, and what the engine would make of it is not guessed.
    private static string[]? Segments(string path)
    {
        if (!path.StartsWith('/'))
        {
            return null;
        }

        var segments = path[1..].Split('/');
        return Array.Exists(segments, string.IsNullOrEmpty) ? null : segments;
    }

    // SECURITY INVARIANT: the gateway relays a list of named reads and a short list of runtime changes, and
    // nothing that is on neither. It never relays the calls that replace the engine's binary, re-execute it, load
    // configuration, write to its store, expose its profiler, have it resolve a name, or have it test a whole
    // group or a provider, whatever secret the request carries.
    private static EngineUiVerdict Relayed(string method, bool isRead, string[] segments)
    {
        if (isRead)
        {
            return IsNamedRead(segments) ? EngineUiVerdict.Forward : EngineUiVerdict.Forbidden;
        }

        return (method.ToUpperInvariant(), segments) switch
        {
            // Select a member, or clear a pin.
            ("PUT" or "DELETE", ["proxies", _]) => EngineUiVerdict.Forward,

            // The routing mode, and no other setting: the body decides, and it has not been read yet.
            ("PATCH", ["configs"]) => EngineUiVerdict.ForwardIfSettingsChangeIsAllowed,

            // Close one connection or all of them.
            ("DELETE", ["connections"] or ["connections", _]) => EngineUiVerdict.Forward,

            // Flush a cache.
            ("POST", ["cache", "fakeip" or "dns", "flush"]) => EngineUiVerdict.Forward,
            _ => EngineUiVerdict.Forbidden,
        };
    }

    // What the engine UI needs in order to show the engine's state. A read is relayed because it is here, not
    // because it is a read: the engine also answers reads that change it, and those are not on the list.
    private static bool IsNamedRead(string[] segments) => segments switch
    {
        // The engine's version, and its running settings.
        ["version"] or ["configs"] => true,

        // Every proxy, one proxy, and the test of one proxy.
        ["proxies"] or ["proxies", _] or ["proxies", _, "delay"] => true,

        // Every group and one group. Not ["group", _, "delay"]: the test of a whole group clears a selection
        // that a person fixed.
        ["group"] or ["group", _] => true,

        // The providers of proxies, one of them, and the providers of rules. Not a provider's health check,
        // which tests every proxy it has.
        ["providers", "proxies"] or ["providers", "proxies", _] or ["providers", "rules"] => true,

        // The rules, and the four things the UI watches as they change.
        ["rules"] or ["connections"] or ["traffic"] or ["memory"] or ["logs"] => true,
        _ => false,
    };

    private static string? BearerToken(string? authorization) =>
        AuthenticationHeaderValue.TryParse(authorization, out var header)
        && string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
        && !string.IsNullOrWhiteSpace(header.Parameter)
            ? header.Parameter
            : null;
}
