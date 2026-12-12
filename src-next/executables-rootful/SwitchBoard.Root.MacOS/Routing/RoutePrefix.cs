using System.Globalization;
using System.Net;
using System.Net.Sockets;
using SwitchBoard.Kernel;

namespace SwitchBoard.Root.MacOS.Routing;

public sealed class RoutePrefix : IEquatable<RoutePrefix>
{
    private readonly byte[] _address;
    private readonly byte[] _mask;

    private RoutePrefix(IPAddress address, int length, byte[] mask)
    {
        _address = address.GetAddressBytes();
        _mask = mask;
        PrefixLength = length;
        Cidr = $"{address}/{length}";
    }

    public string Cidr { get; }
    public int PrefixLength { get; }
    public bool IsIpv6 => _address.Length == 16;
    public ReadOnlySpan<byte> AddressBytes => _address;
    public ReadOnlySpan<byte> NetmaskBytes => _mask;

    public static Result<RoutePrefix> Create(string cidr)
    {
        if (string.IsNullOrEmpty(cidr) || cidr.Length > 48 || cidr.IndexOf('/') <= 0)
        {
            return new InvalidValueError("A route requires a CIDR network.");
        }

        var slash = cidr.IndexOf('/');
        var text = cidr[..slash];
        var suffix = cidr.AsSpan(slash + 1);
        if (text.AsSpan().ContainsAny('%', '[', ']') || !IPAddress.TryParse(text, out var address) || address.IsIPv4MappedToIPv6 ||
            address.AddressFamily == AddressFamily.InterNetwork && address.ToString() != text ||
            suffix.IsEmpty || suffix.Length > 1 && suffix[0] == '0' ||
            !int.TryParse(suffix, NumberStyles.None, CultureInfo.InvariantCulture, out var length))
        {
            return new InvalidValueError("Invalid route prefix.");
        }

        var bytes = address.GetAddressBytes();
        if (length > bytes.Length * 8)
        {
            return new InvalidValueError("Invalid prefix length.");
        }

        var mask = new byte[bytes.Length];
        for (var i = 0; i < mask.Length; i++)
        {
            mask[i] = (byte)(0xff << (8 - Math.Clamp(length - 8 * i, 0, 8)));
            if ((bytes[i] & ~mask[i]) != 0)
            {
                return new InvalidValueError("A route must have zero host bits.");
            }
        }

        return new RoutePrefix(address, length, mask);
    }

    // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
    // XNU may give a zero-based split global precedence, even over interface-bound traffic.
    public UnitResult ValidateNonZeroRoute() => AddressBytes.ContainsAnyExcept((byte)0)
        ? UnitResult.Success() : new SecurityViolationError("Zero-based tunnel routes are forbidden.");

    internal bool Contains(RoutePrefix other)
    {
        if (IsIpv6 != other.IsIpv6 || PrefixLength > other.PrefixLength)
        {
            return false;
        }

        for (var i = 0; i < _mask.Length; ++i)
        {
            if ((other._address[i] & _mask[i]) != _address[i])
            {
                return false;
            }
        }

        return true;
    }

    public bool Equals(RoutePrefix? other) => other?.Cidr == Cidr;
    public override bool Equals(object? obj) => Equals(obj as RoutePrefix);
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Cidr);
    public override string ToString() => Cidr;
}
