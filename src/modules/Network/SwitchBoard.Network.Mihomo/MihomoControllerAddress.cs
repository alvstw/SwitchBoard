using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace SwitchBoard.Network.Mihomo;

/// <summary>A validated location of the engine's controller.</summary>
public sealed class MihomoControllerAddress
{
    private const string UnixPrefix = "unix:";

    // Requests over a Unix socket still need an HTTP authority; this placeholder never leaves the machine.
    private static readonly Uri UnixBaseAddress = new("http://mihomo.invalid/");

    private MihomoControllerAddress(Uri baseAddress, string? unixSocketPath)
    {
        BaseAddress = baseAddress;
        UnixSocketPath = unixSocketPath;
    }

    public Uri BaseAddress { get; }

    /// <summary>The socket to connect through, or <c>null</c> when the controller is reached over loopback TCP.</summary>
    public string? UnixSocketPath { get; }

    // SECURITY INVARIANT: the controller is root-equivalent, so SwitchBoard only ever talks to one on this
    // machine: a Unix socket or a loopback address. A remote controller would put the engine's secret and its
    // control traffic on the network, and is refused outright.
    public static bool TryParse(
        string? value,
        [NotNullWhen(true)] out MihomoControllerAddress? address,
        [NotNullWhen(false)] out string? error)
    {
        address = null;
        error = null;

        if (string.IsNullOrWhiteSpace(value))
        {
            error = "The controller address is empty.";
            return false;
        }

        if (value.StartsWith(UnixPrefix, StringComparison.Ordinal))
        {
            var path = value[UnixPrefix.Length..];
            if (path.StartsWith("///", StringComparison.Ordinal))
            {
                path = path[2..];
            }

            if (!Path.IsPathFullyQualified(path) || path.Any(char.IsControl))
            {
                error = "A Unix socket controller address must be an absolute path, for example unix:/path/to/mihomo.sock.";
                return false;
            }

            address = new MihomoControllerAddress(UnixBaseAddress, path);
            return true;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp)
        {
            error = "The controller address must start with unix: or http://.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || uri.AbsolutePath != "/" || !string.IsNullOrEmpty(uri.Query))
        {
            error = "An HTTP controller address must be only a host and a port.";
            return false;
        }

        if (!IsLoopback(uri))
        {
            error = "An HTTP controller address must be a loopback address such as http://127.0.0.1:9090.";
            return false;
        }

        address = new MihomoControllerAddress(new Uri(uri.GetLeftPart(UriPartial.Authority) + "/"), null);
        return true;
    }

    private static bool IsLoopback(Uri uri) =>
        uri.HostNameType switch
        {
            UriHostNameType.IPv4 or UriHostNameType.IPv6 =>
                IPAddress.TryParse(uri.IdnHost, out var ip) && IPAddress.IsLoopback(ip),

            // Only the literal name is accepted; other names would be resolved through DNS the engine controls.
            UriHostNameType.Dns => string.Equals(uri.IdnHost, "localhost", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
}
