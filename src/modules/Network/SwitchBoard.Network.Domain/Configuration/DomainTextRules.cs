using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Text;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Configuration;

/// <summary>
/// Pure boundary-validation helpers for Unicode safety, strict IP/hostname parsing, port specs,
/// DNS resolver syntax, and structural equality of immutable value-object collections.
/// </summary>
internal static class DomainTextRules
{
    public static bool ContainsDisallowedChars(string? value)
    {
        if (value is null)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            if (Rune.DecodeFromUtf16(value.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                return true;
            }

            if (Rune.IsControl(rune) || IsDisallowedFormatOrBidi(rune))
            {
                return true;
            }

            i += used - 1;
        }

        return false;
    }

    public static bool IsDisallowedFormatOrBidi(Rune rune) =>
        rune.Value is 0x061C or 0x200E or 0x200F or (>= 0x202A and <= 0x202E) or (>= 0x2066 and <= 0x2069)
        || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse;

    public static bool ContainsWhitespace(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsWhiteSpace(ch))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsBoundedVisibleText([NotNullWhen(true)] string? value, int maxLength) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maxLength
        && !ContainsDisallowedChars(value);

    public static bool IsSafeToken([NotNullWhen(true)] string? value, int maxLength) =>
        IsBoundedVisibleText(value, maxLength)
        && !ContainsWhitespace(value);

    public static bool ContainsPathTraversal(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var segments = value.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (segment == "..")
            {
                return true;
            }
        }

        return false;
    }

    public static bool TryParseStrictIpAddress(
        string? raw,
        [NotNullWhen(true)] out IPAddress? address,
        out bool isIpv4)
    {
        address = null;
        isIpv4 = false;

        if (string.IsNullOrWhiteSpace(raw)
            || ContainsDisallowedChars(raw)
            || ContainsWhitespace(raw)
            || raw.Contains('%'))
        {
            return false;
        }

        if (!IPAddress.TryParse(raw, out var parsed))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!parsed.TryWriteBytes(bytes, out var bytesWritten))
        {
            return false;
        }

        if (bytesWritten == 4)
        {
            if (!IsStrictDottedQuadIpv4(raw))
            {
                return false;
            }

            address = parsed;
            isIpv4 = true;
            return true;
        }

        if (bytesWritten == 16 && raw.Contains(':'))
        {
            address = parsed;
            isIpv4 = false;
            return true;
        }

        return false;
    }

    public static bool IsStrictDottedQuadIpv4(string text)
    {
        var octetCount = 0;
        var i = 0;
        while (i < text.Length)
        {
            if (octetCount == 4)
            {
                return false;
            }

            var start = i;
            var value = 0;
            while (i < text.Length && text[i] != '.')
            {
                var ch = text[i];
                if (ch is < '0' or > '9')
                {
                    return false;
                }

                value = (value * 10) + (ch - '0');
                if (value > 255)
                {
                    return false;
                }

                i++;
            }

            var len = i - start;
            if (len is < 1 or > 3)
            {
                return false;
            }

            if (len > 1 && text[start] == '0')
            {
                return false;
            }

            octetCount++;
            if (i < text.Length)
            {
                if (i == text.Length - 1)
                {
                    return false;
                }

                i++;
            }
        }

        return octetCount == 4;
    }

    public static bool IsValidRfcHostname(string? raw)
    {
        if (string.IsNullOrEmpty(raw)
            || ContainsDisallowedChars(raw)
            || ContainsWhitespace(raw))
        {
            return false;
        }

        if (Encoding.UTF8.GetByteCount(raw) > NetworkLimits.MaxHostLength)
        {
            return false;
        }

        var span = raw.AsSpan();
        if (span.Length > 1 && span[^1] == '.')
        {
            span = span[..^1];
        }

        if (span.IsEmpty || span[0] == '.' || span[^1] == '.')
        {
            return false;
        }

        var index = 0;
        var lastLabelAllDigits = true;

        while (index < span.Length)
        {
            var dot = span[index..].IndexOf('.');
            var label = dot < 0 ? span[index..] : span.Slice(index, dot);

            if (label.IsEmpty || label.Length > 63)
            {
                return false;
            }

            if (!IsAsciiLetterOrDigit(label[0]) || !IsAsciiLetterOrDigit(label[^1]))
            {
                return false;
            }

            var allDigits = true;
            foreach (var ch in label)
            {
                if (ch is >= '0' and <= '9')
                {
                    continue;
                }

                allDigits = false;
                if (!IsAsciiLetter(ch) && ch != '-')
                {
                    return false;
                }
            }

            lastLabelAllDigits = allDigits;

            if (dot < 0)
            {
                break;
            }

            index += dot + 1;
        }

        return !lastLabelAllDigits;
    }

    public static bool IsValidHostOrIp([NotNullWhen(true)] string? raw) =>
        !string.IsNullOrEmpty(raw)
        && (TryParseStrictIpAddress(raw, out _, out _) || IsValidRfcHostname(raw));

    public static bool IsValidPortText(string? portText) =>
        TryParsePort(portText, out _);

    public static bool TryParsePort(string? portText, out int port)
    {
        port = 0;
        if (string.IsNullOrEmpty(portText) || (portText.Length > 1 && portText[0] == '0'))
        {
            return false;
        }

        return int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port)
            && port is >= 1 and <= 65535;
    }

    public static bool IsValidPortOrRange(string? spec)
    {
        if (string.IsNullOrWhiteSpace(spec) || ContainsWhitespace(spec) || ContainsDisallowedChars(spec))
        {
            return false;
        }

        var dash = spec.IndexOf('-');
        if (dash < 0)
        {
            return IsValidPortText(spec);
        }

        if (dash != spec.LastIndexOf('-') || dash == 0 || dash == spec.Length - 1)
        {
            return false;
        }

        return TryParsePort(spec[..dash], out var start)
            && TryParsePort(spec[(dash + 1)..], out var end)
            && start < end;
    }

    public static bool IsValidDnsHijackSpec(string? spec)
    {
        if (!IsSafeToken(spec, 128))
        {
            return false;
        }

        var target = spec;
        if (target.StartsWith("tcp://", StringComparison.OrdinalIgnoreCase)
            || target.StartsWith("udp://", StringComparison.OrdinalIgnoreCase))
        {
            target = target[6..];
        }

        var colon = target.LastIndexOf(':');
        if (colon <= 0 || colon == target.Length - 1)
        {
            return false;
        }

        var hostPart = target[..colon];
        var portPart = target[(colon + 1)..];
        if (!IsValidPortText(portPart))
        {
            return false;
        }

        if (string.Equals(hostPart, "any", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (hostPart.StartsWith('[') && hostPart.EndsWith(']') && hostPart.Length > 2)
        {
            return TryParseStrictIpAddress(hostPart[1..^1], out _, out var isIpv4) && !isIpv4;
        }

        return IsValidHostOrIp(hostPart);
    }

    public static bool TryExtractResolverHost(string? raw, out string host, out string? egressTag)
    {
        host = string.Empty;
        egressTag = null;

        if (string.IsNullOrWhiteSpace(raw) || ContainsDisallowedChars(raw))
        {
            return false;
        }

        var working = raw.Trim();
        var hashIndex = working.IndexOf('#');
        if (hashIndex >= 0)
        {
            egressTag = working[(hashIndex + 1)..];
            working = working[..hashIndex];
            if (string.IsNullOrWhiteSpace(egressTag)
                || egressTag.Trim().Length != egressTag.Length
                || working.Length == 0
                || egressTag.Contains('#')
                || egressTag.Contains(','))
            {
                return false;
            }
        }

        if (ContainsWhitespace(working))
        {
            return false;
        }

        if (string.Equals(working, "system", StringComparison.OrdinalIgnoreCase)
            || string.Equals(working, "dhcp://system", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (working.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(working, UriKind.Absolute, out var uri))
            {
                return false;
            }

            if (uri.Scheme is not ("https" or "http" or "tls" or "quic" or "tcp" or "udp"))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(uri.Host))
            {
                return false;
            }

            var uriHost = uri.Host;
            if (uriHost.StartsWith('[') && uriHost.EndsWith(']') && uriHost.Length > 2)
            {
                uriHost = uriHost[1..^1];
            }

            if (!IsValidHostOrIp(uriHost))
            {
                return false;
            }

            host = uriHost;
            return true;
        }

        if (TryParseStrictIpAddress(working, out _, out _))
        {
            host = working;
            return true;
        }

        if (working.StartsWith('['))
        {
            var close = working.IndexOf(']');
            if (close <= 1 || close + 2 >= working.Length || working[close + 1] != ':')
            {
                return false;
            }

            var ipPart = working[1..close];
            var portPart = working[(close + 2)..];
            if (TryParseStrictIpAddress(ipPart, out _, out var isIpv4) && !isIpv4 && IsValidPortText(portPart))
            {
                host = ipPart;
                return true;
            }

            return false;
        }

        var colon = working.LastIndexOf(':');
        if (colon > 0 && working.IndexOf(':') == colon)
        {
            var hostPart = working[..colon];
            var portPart = working[(colon + 1)..];
            if (IsValidHostOrIp(hostPart) && IsValidPortText(portPart))
            {
                host = hostPart;
                return true;
            }

            return false;
        }

        if (IsValidRfcHostname(working))
        {
            host = working;
            return true;
        }

        return false;
    }

    public static bool SequenceEquals<T>(IReadOnlyList<T> left, IReadOnlyList<T> right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left.Count != right.Count)
        {
            return false;
        }

        var comparer = EqualityComparer<T>.Default;
        for (var i = 0; i < left.Count; i++)
        {
            if (!comparer.Equals(left[i], right[i]))
            {
                return false;
            }
        }

        return true;
    }

    public static bool StringSequenceEquals(IReadOnlyList<string> left, IReadOnlyList<string> right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left.Count != right.Count)
        {
            return false;
        }

        for (var i = 0; i < left.Count; i++)
        {
            if (!string.Equals(left[i], right[i], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    public static bool DictionaryEquals<TKey, TValue>(
        IReadOnlyDictionary<TKey, TValue> left,
        IReadOnlyDictionary<TKey, TValue> right)
        where TKey : notnull
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left.Count != right.Count)
        {
            return false;
        }

        var valueComparer = EqualityComparer<TValue>.Default;
        foreach (var kv in left)
        {
            if (!right.TryGetValue(kv.Key, out var otherValue) || !valueComparer.Equals(kv.Value, otherValue))
            {
                return false;
            }
        }

        return true;
    }

    public static void AddSequenceHash<T>(ref HashCode hash, IReadOnlyList<T> items)
    {
        hash.Add(items.Count);
        foreach (var item in items)
        {
            hash.Add(item);
        }
    }

    public static void AddStringSequenceHash(ref HashCode hash, IReadOnlyList<string> items)
    {
        hash.Add(items.Count);
        foreach (var item in items)
        {
            hash.Add(item, StringComparer.Ordinal);
        }
    }

    private static bool IsAsciiLetter(char ch) =>
        ch is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z');

    private static bool IsAsciiLetterOrDigit(char ch) =>
        IsAsciiLetter(ch) || ch is >= '0' and <= '9';
}
