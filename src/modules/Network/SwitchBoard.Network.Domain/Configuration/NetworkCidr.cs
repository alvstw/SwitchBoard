using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Canonical IPv4 or IPv6 CIDR network prefix with exact interval geometry.
/// </summary>
public sealed record NetworkCidr : IComparable<NetworkCidr>
{
    public bool IsIpv4 { get; }

    public bool IsIpv6 => !IsIpv4;

    public UInt128 Network { get; }

    public int PrefixLength { get; }

    public string Value { get; }

    public UInt128 Mask => ComputeMask(IsIpv4, PrefixLength);

    public UInt128 FirstAddress => Network;

    public UInt128 LastAddress => IsIpv4
        ? Network | (~Mask & 0xFFFF_FFFFUL)
        : Network | ~Mask;

    public bool IsZeroNetwork => Network == UInt128.Zero;

    private NetworkCidr(bool isIpv4, UInt128 network, int prefixLength, string value)
    {
        IsIpv4 = isIpv4;
        Network = network;
        PrefixLength = prefixLength;
        Value = value;
    }

    public static Result<NetworkCidr> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || DomainTextRules.ContainsDisallowedChars(raw)
            || DomainTextRules.ContainsWhitespace(raw))
        {
            return new InvalidValueError("NetworkCidr must be a valid IPv4 or IPv6 CIDR prefix.", nameof(raw));
        }

        var slashIndex = raw.IndexOf('/');
        if (slashIndex <= 0 || slashIndex != raw.LastIndexOf('/'))
        {
            return new InvalidValueError("NetworkCidr must contain exactly one '/' separator.", nameof(raw));
        }

        var ipPart = raw[..slashIndex];
        var prefixPart = raw[(slashIndex + 1)..];

        if (!DomainTextRules.TryParseStrictIpAddress(ipPart, out var address, out var isIpv4))
        {
            return new InvalidValueError("NetworkCidr contains an invalid IP address.", nameof(raw));
        }

        if (string.IsNullOrEmpty(prefixPart)
            || (prefixPart.Length > 1 && prefixPart[0] == '0')
            || !int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out var prefixLength))
        {
            return new InvalidValueError("NetworkCidr contains an invalid prefix length.", nameof(raw));
        }

        var maxPrefix = isIpv4 ? 32 : 128;
        if (prefixLength < 0 || prefixLength > maxPrefix)
        {
            return new InvalidValueError(
                $"NetworkCidr prefix length must be between 0 and {maxPrefix}.",
                nameof(raw));
        }

        var rawAddress = ToUInt128(address, isIpv4);
        var mask = ComputeMask(isIpv4, prefixLength);
        return FromNormalized(isIpv4, rawAddress & mask, prefixLength);
    }

    internal static NetworkCidr FromNormalized(bool isIpv4, UInt128 network, int prefixLength) =>
        new(isIpv4, network, prefixLength, FormatCidr(isIpv4, network, prefixLength));

    public bool Overlaps(NetworkCidr other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return CidrAlgebra.Overlaps(this, other);
    }

    public bool Contains(NetworkCidr other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return CidrAlgebra.Contains(this, other);
    }

    public bool IsPrivateNonLinkLocal() => CidrAlgebra.IsPrivateNonLinkLocal(this);

    /// <summary>
    /// Derives the <c>.1</c> host IPv4 address inside an IPv4 CIDR
    /// (e.g. <c>198.18.0.0/16</c> -&gt; <c>198.18.0.1</c>), or <see langword="null"/> for IPv6 or prefixes &gt; /29.
    /// </summary>
    public string? DeriveHostOneIp()
    {
        if (!IsIpv4 || PrefixLength > 29)
        {
            return null;
        }

        var host = (uint)(FirstAddress + 1);
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, host);
        return new IPAddress(bytes).ToString();
    }

    /// <summary>
    /// Derives the <c>.1</c> host address inside an IPv4 CIDR while preserving the prefix length
    /// (e.g. <c>198.18.0.0/16</c> -&gt; <c>198.18.0.1/16</c>), or <see langword="null"/> for IPv6 or prefixes &gt; /29.
    /// </summary>
    public string? DeriveHostOneCidr() =>
        DeriveHostOneIp() is { } ip ? $"{ip}/{PrefixLength.ToString(CultureInfo.InvariantCulture)}" : null;

    /// <summary>
    /// Derives the <c>.2</c> host IPv4 address inside an IPv4 CIDR (e.g. <c>198.18.0.0/16</c> -&gt; <c>198.18.0.2</c>),
    /// or <see langword="null"/> for IPv6 or prefixes &gt; /29.
    /// </summary>
    public string? DeriveHostTwoIp()
    {
        if (!IsIpv4 || PrefixLength > 29)
        {
            return null;
        }

        var host = (uint)(FirstAddress + 2);
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, host);
        return new IPAddress(bytes).ToString();
    }

    public int CompareTo(NetworkCidr? other)
    {
        if (other is null)
        {
            return 1;
        }

        if (IsIpv4 != other.IsIpv4)
        {
            return IsIpv4 ? -1 : 1;
        }

        var netCmp = Network.CompareTo(other.Network);
        return netCmp != 0 ? netCmp : PrefixLength.CompareTo(other.PrefixLength);
    }

    public override string ToString() => Value;

    private static UInt128 ComputeMask(bool isIpv4, int prefixLength) =>
        prefixLength == 0
            ? UInt128.Zero
            : isIpv4
                ? (uint.MaxValue << (32 - prefixLength)) & 0xFFFF_FFFFUL
                : UInt128.MaxValue << (128 - prefixLength);

    private static UInt128 ToUInt128(IPAddress address, bool isIpv4)
    {
        if (isIpv4)
        {
            Span<byte> v4 = stackalloc byte[4];
            address.TryWriteBytes(v4, out _);
            return BinaryPrimitives.ReadUInt32BigEndian(v4);
        }

        Span<byte> v6 = stackalloc byte[16];
        address.TryWriteBytes(v6, out _);
        return BinaryPrimitives.ReadUInt128BigEndian(v6);
    }

    private static string FormatCidr(bool isIpv4, UInt128 network, int prefixLength)
    {
        if (isIpv4)
        {
            Span<byte> v4 = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(v4, (uint)network);
            return $"{new IPAddress(v4)}/{prefixLength.ToString(CultureInfo.InvariantCulture)}";
        }

        Span<byte> v6 = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(v6, network);
        return $"{new IPAddress(v6)}/{prefixLength.ToString(CultureInfo.InvariantCulture)}";
    }
}

/// <summary>
/// Exact set-algebra operations over <see cref="NetworkCidr"/> intervals: overlap, containment,
/// coverage, and minimal aligned prefix decomposition after set subtraction.
/// </summary>
public static class CidrAlgebra
{
    private static readonly NetworkCidr Rfc1918A = NetworkCidr.Create("10.0.0.0/8").Value;
    private static readonly NetworkCidr Rfc1918B = NetworkCidr.Create("172.16.0.0/12").Value;
    private static readonly NetworkCidr Rfc1918C = NetworkCidr.Create("192.168.0.0/16").Value;
    private static readonly NetworkCidr Ipv6UniqueLocal = NetworkCidr.Create("fc00::/7").Value;

    public static bool Overlaps(NetworkCidr a, NetworkCidr b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);

        if (a.IsIpv4 != b.IsIpv4)
        {
            return false;
        }

        return a.FirstAddress <= b.LastAddress && b.FirstAddress <= a.LastAddress;
    }

    public static bool Contains(NetworkCidr outer, NetworkCidr inner)
    {
        ArgumentNullException.ThrowIfNull(outer);
        ArgumentNullException.ThrowIfNull(inner);

        return outer.IsIpv4 == inner.IsIpv4
            && outer.FirstAddress <= inner.FirstAddress
            && outer.LastAddress >= inner.LastAddress;
    }

    public static bool IsZeroNetwork(NetworkCidr cidr)
    {
        ArgumentNullException.ThrowIfNull(cidr);
        return cidr.IsZeroNetwork;
    }

    public static bool IsPrivateNonLinkLocal(NetworkCidr cidr)
    {
        ArgumentNullException.ThrowIfNull(cidr);

        if (cidr.IsIpv4)
        {
            return Overlaps(cidr, Rfc1918A) || Overlaps(cidr, Rfc1918B) || Overlaps(cidr, Rfc1918C);
        }

        return Overlaps(cidr, Ipv6UniqueLocal);
    }

    public static bool Covers(IReadOnlyList<NetworkCidr> effectivePrefixes, NetworkCidr target)
    {
        ArgumentNullException.ThrowIfNull(effectivePrefixes);
        ArgumentNullException.ThrowIfNull(target);

        return SubtractAndNormalize([target], effectivePrefixes, target.IsIpv6).Count == 0;
    }

    public static IReadOnlyList<NetworkCidr> SubtractAndNormalizeIpv4(
        IEnumerable<NetworkCidr> includes,
        IEnumerable<NetworkCidr> excludes) =>
        SubtractAndNormalize(includes, excludes, ipv6: false);

    public static IReadOnlyList<NetworkCidr> SubtractAndNormalizeIpv6(
        IEnumerable<NetworkCidr> includes,
        IEnumerable<NetworkCidr> excludes) =>
        SubtractAndNormalize(includes, excludes, ipv6: true);

    /// <summary>
    /// Computes the sorted minimal canonical aligned CIDR cover for <paramref name="includes"/> minus
    /// <paramref name="excludes"/> across both IPv4 and IPv6 families.
    /// </summary>
    public static IReadOnlyList<NetworkCidr> SubtractAndNormalize(
        IEnumerable<NetworkCidr> includes,
        IEnumerable<NetworkCidr> excludes)
    {
        ArgumentNullException.ThrowIfNull(includes);
        ArgumentNullException.ThrowIfNull(excludes);

        var includeList = includes as IReadOnlyList<NetworkCidr> ?? [.. includes];
        var excludeList = excludes as IReadOnlyList<NetworkCidr> ?? [.. excludes];

        var v4 = SubtractAndNormalize(includeList, excludeList, ipv6: false);
        var v6 = SubtractAndNormalize(includeList, excludeList, ipv6: true);

        if (v6.Count == 0)
        {
            return v4;
        }

        if (v4.Count == 0)
        {
            return v6;
        }

        var combined = new List<NetworkCidr>(v4.Count + v6.Count);
        combined.AddRange(v4);
        combined.AddRange(v6);
        return combined;
    }

    /// <summary>
    /// Computes the sorted minimal canonical aligned CIDR cover for <paramref name="includes"/> minus
    /// <paramref name="excludes"/> within a single address family.
    /// </summary>
    public static IReadOnlyList<NetworkCidr> SubtractAndNormalize(
        IEnumerable<NetworkCidr> includes,
        IEnumerable<NetworkCidr> excludes,
        bool ipv6)
    {
        ArgumentNullException.ThrowIfNull(includes);
        ArgumentNullException.ThrowIfNull(excludes);

        var isIpv4 = !ipv6;
        var totalBits = isIpv4 ? 32 : 128;
        UInt128 maxAddress = isIpv4 ? uint.MaxValue : UInt128.MaxValue;

        var mergedIncludes = MergeIntervals(includes, isIpv4, maxAddress);
        if (mergedIncludes.Count == 0)
        {
            return [];
        }

        var mergedExcludes = MergeIntervals(excludes, isIpv4, maxAddress);
        var remaining = SubtractIntervals(mergedIncludes, mergedExcludes);
        if (remaining.Count == 0)
        {
            return [];
        }

        var result = new List<NetworkCidr>();
        foreach (var (start, end) in remaining)
        {
            DecomposeInterval(start, end, isIpv4, totalBits, maxAddress, result);
        }

        return result;
    }

    private static List<(UInt128 Start, UInt128 End)> MergeIntervals(
        IEnumerable<NetworkCidr> cidrs,
        bool isIpv4,
        UInt128 maxAddress)
    {
        var raw = new List<(UInt128 Start, UInt128 End)>();
        foreach (var cidr in cidrs)
        {
            if (cidr.IsIpv4 == isIpv4)
            {
                raw.Add((cidr.FirstAddress, cidr.LastAddress));
            }
        }

        if (raw.Count <= 1)
        {
            return raw;
        }

        raw.Sort(static (a, b) =>
        {
            var cmp = a.Start.CompareTo(b.Start);
            return cmp != 0 ? cmp : a.End.CompareTo(b.End);
        });

        var merged = new List<(UInt128 Start, UInt128 End)>(raw.Count);
        var (curStart, curEnd) = raw[0];

        for (var i = 1; i < raw.Count; i++)
        {
            var (nextStart, nextEnd) = raw[i];
            if (nextStart <= curEnd || (curEnd < maxAddress && nextStart == curEnd + 1))
            {
                if (nextEnd > curEnd)
                {
                    curEnd = nextEnd;
                }
            }
            else
            {
                merged.Add((curStart, curEnd));
                curStart = nextStart;
                curEnd = nextEnd;
            }
        }

        merged.Add((curStart, curEnd));
        return merged;
    }

    private static List<(UInt128 Start, UInt128 End)> SubtractIntervals(
        List<(UInt128 Start, UInt128 End)> includes,
        List<(UInt128 Start, UInt128 End)> excludes)
    {
        if (excludes.Count == 0)
        {
            return includes;
        }

        var result = new List<(UInt128 Start, UInt128 End)>(includes.Count);
        var exIdx = 0;

        foreach (var (incStart, incEnd) in includes)
        {
            var curStart = incStart;
            var hasRemaining = true;

            while (exIdx < excludes.Count && excludes[exIdx].End < curStart)
            {
                exIdx++;
            }

            while (hasRemaining && exIdx < excludes.Count)
            {
                var (exStart, exEnd) = excludes[exIdx];
                if (exStart > incEnd)
                {
                    break;
                }

                if (exStart > curStart)
                {
                    result.Add((curStart, exStart - 1));
                }

                if (exEnd >= incEnd)
                {
                    hasRemaining = false;
                    break;
                }

                curStart = exEnd + 1;
                exIdx++;
            }

            if (hasRemaining)
            {
                result.Add((curStart, incEnd));
            }
        }

        return result;
    }

    private static void DecomposeInterval(
        UInt128 start,
        UInt128 end,
        bool isIpv4,
        int totalBits,
        UInt128 maxAddress,
        List<NetworkCidr> output)
    {
        var cur = start;
        while (true)
        {
            var maxAlignBits = cur == UInt128.Zero
                ? totalBits
                : Math.Min(totalBits, (int)UInt128.TrailingZeroCount(cur));

            var remaining = end - cur;
            var maxSpanBits = remaining == maxAddress
                ? totalBits
                : 127 - (int)UInt128.LeadingZeroCount(remaining + 1);

            var hostBits = Math.Min(maxAlignBits, maxSpanBits);
            var blockMask = hostBits switch
            {
                0 => UInt128.Zero,
                128 => UInt128.MaxValue,
                _ => (UInt128.One << hostBits) - UInt128.One,
            };

            var blockLast = cur | blockMask;
            output.Add(NetworkCidr.FromNormalized(isIpv4, cur, totalBits - hostBits));

            if (blockLast >= end)
            {
                break;
            }

            cur = blockLast + 1;
        }
    }
}
