using System.Text;
using System.Text.RegularExpressions;
using System.Text.Unicode;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Single source of truth for mihomo geodata storage filenames, engine-home filenames,
/// and required-asset detection from compiled YAML. Shared by Root, Mihomo.Control, and Installer.
/// </summary>
public readonly record struct MihomoGeodataAsset(
    GeodataKind Kind,
    string StoredFileName,
    string EngineFileName);

public static class MihomoGeodataCatalog
{
    public const int MaxAssetBytes = 64 * 1024 * 1024;

    public static IReadOnlyList<MihomoGeodataAsset> All { get; } =
    [
        // Upstream mihomo v1.19.35 constant/path.go uses "Country.mmdb" (case-sensitive on APFS case-sensitive volumes).
        new(GeodataKind.CountryMmdb, "country.mmdb", "Country.mmdb"),
        new(GeodataKind.GeoIp, "geoip.dat", "geoip.dat"),
        new(GeodataKind.GeoSite, "geosite.dat", "geosite.dat"),
        new(GeodataKind.AsnMmdb, "asn.mmdb", "ASN.mmdb"),
    ];

    private static ReadOnlySpan<byte> MaxMindMetadataMarker =>
        [0xAB, 0xCD, 0xEF, (byte)'M', (byte)'a', (byte)'x', (byte)'M', (byte)'i', (byte)'n', (byte)'d', (byte)'.', (byte)'c', (byte)'o', (byte)'m'];

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Upstream mihomo v1.19.35 downloads replacement geodata when a local file is either missing OR fails format parsing.
    // Decode MaxMind DB v2 binary metadata + search-tree separator and full V2Ray GeoIPList/GeoSiteList protobufs
    // before promoting, staging, or launching with any geodata file.
    public static UnitResult VerifyGeodataIntegrity(GeodataKind kind, ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty || bytes.Length > MaxAssetBytes)
        {
            return new SecurityViolationError("Geodata asset is empty or exceeds size limit.");
        }

        return kind switch
        {
            GeodataKind.CountryMmdb or GeodataKind.AsnMmdb => VerifyMmdb(bytes),
            GeodataKind.GeoIp or GeodataKind.GeoSite => VerifyV2RayDat(kind, bytes),
            _ => new InvalidValueError("Unsupported geodata kind."),
        };
    }

    private static UnitResult VerifyMmdb(ReadOnlySpan<byte> bytes)
    {
        const int maxMetadataWindow = 128 * 1024;
        var windowStart = Math.Max(0, bytes.Length - maxMetadataWindow);
        var window = bytes[windowStart..];
        var markerIndex = window.LastIndexOf(MaxMindMetadataMarker);
        if (markerIndex < 0)
        {
            return new SecurityViolationError("MaxMind DB asset is missing the required metadata marker.");
        }

        var markerPos = windowStart + markerIndex;
        var metadataStart = markerPos + MaxMindMetadataMarker.Length;
        var offset = metadataStart;
        var nodes = 0;
        if (!TryReadMmdbControl(bytes, ref offset, out var rootType, out var mapEntries) || rootType != 7)
        {
            return new SecurityViolationError("MaxMind DB asset metadata root must be a valid MMDB map.");
        }

        uint? nodeCount = null;
        uint? recordSize = null;
        uint? ipVersion = null;
        uint? majorVersion = null;
        var hasMinorVersion = false;
        var seenKeys = new HashSet<string>(StringComparer.Ordinal);

        for (var i = 0; i < mapEntries; i++)
        {
            if (++nodes > 4096
                || !TryReadMmdbStringKey(bytes, metadataStart, ref offset, depth: 1, ref nodes, out var key)
                || string.IsNullOrEmpty(key)
                || !seenKeys.Add(key))
            {
                return new SecurityViolationError("MaxMind DB asset metadata map is malformed, truncated, or contains duplicate keys.");
            }

            // Enforce exact MaxMind DB v2 / maxminddb-golang Metadata struct field types for all 9 recognized fields
            // so upstream mihomo's mmdb.Verify() cannot reject a promoted file and trigger a privileged download.
            switch (key)
            {
                case "languages":
                    if (!TryDecodeMmdbStringArray(bytes, metadataStart, ref offset, depth: 1, ref nodes))
                    {
                        return new SecurityViolationError("Invalid MMDB languages metadata array.");
                    }

                    break;
                case "description":
                    if (!TryDecodeMmdbStringMap(bytes, metadataStart, ref offset, depth: 1, ref nodes))
                    {
                        return new SecurityViolationError("Invalid MMDB description metadata map.");
                    }

                    break;
                default:
                    if (!TryDecodeMmdbValue(bytes, metadataStart, ref offset, depth: 1, ref nodes, out var valType, out var valUint))
                    {
                        return new SecurityViolationError("MaxMind DB asset metadata map value is malformed or truncated.");
                    }

                    switch (key)
                    {
                        case "node_count":
                            if (valType != 6 || valUint is null) return new SecurityViolationError("Invalid MMDB node_count.");
                            nodeCount = valUint.Value;
                            break;
                        case "record_size":
                            if (valType != 5 || valUint is null) return new SecurityViolationError("Invalid MMDB record_size.");
                            recordSize = valUint.Value;
                            break;
                        case "ip_version":
                            if (valType != 5 || valUint is null) return new SecurityViolationError("Invalid MMDB ip_version.");
                            ipVersion = valUint.Value;
                            break;
                        case "binary_format_major_version":
                            if (valType != 5 || valUint is null) return new SecurityViolationError("Invalid MMDB binary_format_major_version.");
                            majorVersion = valUint.Value;
                            break;
                        case "binary_format_minor_version":
                            if (valType != 5 || valUint is null) return new SecurityViolationError("Invalid MMDB binary_format_minor_version.");
                            hasMinorVersion = true;
                            break;
                        case "build_epoch":
                            if (valType != 9) return new SecurityViolationError("Invalid MMDB build_epoch.");
                            break;
                        case "database_type":
                            if (valType != 2) return new SecurityViolationError("Invalid MMDB database_type.");
                            break;
                    }

                    break;
            }
        }

        if (offset != bytes.Length
            || nodeCount is not > 0
            || recordSize is not (24u or 28u or 32u)
            || ipVersion is not (4u or 6u)
            || majorVersion != 2u
            || !hasMinorVersion)
        {
            return new SecurityViolationError("MaxMind DB asset metadata fields are incomplete or unsupported.");
        }

        // MaxMind DB v2 spec: search tree occupies node_count * (record_size * 2) / 8 bytes,
        // immediately followed by a 16-byte all-zero data section separator before the metadata marker.
        var treeBytes = (long)nodeCount.Value * (recordSize.Value * 2L) / 8L;
        if (treeBytes <= 0 || treeBytes + 16 > markerPos)
        {
            return new SecurityViolationError("MaxMind DB search tree bounds exceed file layout.");
        }

        var separator = bytes.Slice((int)treeBytes, 16);
        if (separator.IndexOfAnyExcept((byte)0) >= 0)
        {
            return new SecurityViolationError("MaxMind DB 16-byte zero separator after search tree is invalid.");
        }

        return UnitResult.Success();
    }

    private static bool TryReadMmdbControl(ReadOnlySpan<byte> data, ref int offset, out int type, out int size)
    {
        type = 0;
        size = 0;
        if (offset >= data.Length)
        {
            return false;
        }

        var ctrl = data[offset++];
        type = ctrl >> 5;
        var sizeBits = ctrl & 0x1F;
        if (type == 0)
        {
            if (offset >= data.Length)
            {
                return false;
            }

            type = data[offset++] + 7;
        }

        // Reject cache containers (12) and unknown types (>15); pointers (1) are decoded explicitly relative to metadataStart.
        if (type is 12 or < 1 or > 15)
        {
            return false;
        }

        if (type == 1)
        {
            var pointerSize = (sizeBits >> 3) & 0x03;
            var lowBits = sizeBits & 0x07;
            if (pointerSize == 0)
            {
                if (offset >= data.Length) return false;
                size = (lowBits << 8) | data[offset++];
                return true;
            }

            if (pointerSize == 1)
            {
                if (offset + 2 > data.Length) return false;
                size = ((lowBits << 16) | (data[offset] << 8) | data[offset + 1]) + 2048;
                offset += 2;
                return true;
            }

            if (pointerSize == 2)
            {
                if (offset + 3 > data.Length) return false;
                size = ((lowBits << 24) | (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]) + 526336;
                offset += 3;
                return true;
            }

            if (offset + 4 > data.Length) return false;
            var raw32 = ((uint)data[offset] << 24)
                | ((uint)data[offset + 1] << 16)
                | ((uint)data[offset + 2] << 8)
                | data[offset + 3];
            offset += 4;
            if (raw32 > int.MaxValue) return false;
            size = (int)raw32;
            return true;
        }

        if (type == 14)
        {
            if (sizeBits > 1)
            {
                return false;
            }

            size = sizeBits;
            return true;
        }

        if (sizeBits < 29)
        {
            size = sizeBits;
            return true;
        }

        if (sizeBits == 29)
        {
            if (offset >= data.Length) return false;
            size = 29 + data[offset++];
            return true;
        }

        if (sizeBits == 30)
        {
            if (offset + 2 > data.Length) return false;
            size = 285 + ((data[offset] << 8) | data[offset + 1]);
            offset += 2;
            return true;
        }

        if (offset + 3 > data.Length) return false;
        size = 65821 + ((data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]);
        offset += 3;
        return true;
    }

    private static bool TryReadMmdbStringKey(ReadOnlySpan<byte> data, int metadataStart, ref int offset, int depth, ref int nodes, out string key)
    {
        key = string.Empty;
        if (depth > 8 || ++nodes > 4096 || !TryReadMmdbControl(data, ref offset, out var type, out var size))
        {
            return false;
        }

        if (type == 1)
        {
            if (size < 0 || size >= data.Length - metadataStart)
            {
                return false;
            }

            var target = metadataStart + size;
            return TryReadMmdbStringKey(data, metadataStart, ref target, depth + 1, ref nodes, out key);
        }

        if (type != 2 || size > data.Length - offset)
        {
            return false;
        }

        var slice = data.Slice(offset, size);
        offset += size;
        if (!Utf8.IsValid(slice))
        {
            return false;
        }

        key = size <= 128 ? Encoding.UTF8.GetString(slice) : string.Empty;
        return true;
    }

    private static bool TryDecodeMmdbStringArray(ReadOnlySpan<byte> data, int metadataStart, ref int offset, int depth, ref int nodes)
    {
        if (depth > 8 || ++nodes > 4096 || !TryReadMmdbControl(data, ref offset, out var type, out var size))
        {
            return false;
        }

        if (type == 1)
        {
            if (size < 0 || size >= data.Length - metadataStart)
            {
                return false;
            }

            var target = metadataStart + size;
            return TryDecodeMmdbStringArray(data, metadataStart, ref target, depth + 1, ref nodes);
        }

        if (type != 11)
        {
            return false;
        }

        for (var i = 0; i < size; i++)
        {
            if (!TryDecodeMmdbValue(data, metadataStart, ref offset, depth + 1, ref nodes, out var elemType, out _)
                || elemType != 2)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryDecodeMmdbStringMap(ReadOnlySpan<byte> data, int metadataStart, ref int offset, int depth, ref int nodes)
    {
        if (depth > 8 || ++nodes > 4096 || !TryReadMmdbControl(data, ref offset, out var type, out var size))
        {
            return false;
        }

        if (type == 1)
        {
            if (size < 0 || size >= data.Length - metadataStart)
            {
                return false;
            }

            var target = metadataStart + size;
            return TryDecodeMmdbStringMap(data, metadataStart, ref target, depth + 1, ref nodes);
        }

        if (type != 7)
        {
            return false;
        }

        for (var i = 0; i < size; i++)
        {
            if (!TryReadMmdbStringKey(data, metadataStart, ref offset, depth + 1, ref nodes, out _)
                || !TryDecodeMmdbValue(data, metadataStart, ref offset, depth + 1, ref nodes, out var valType, out _)
                || valType != 2)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryDecodeMmdbValue(ReadOnlySpan<byte> data, int metadataStart, ref int offset, int depth, ref int nodes,
        out int type, out uint? uintValue)
    {
        uintValue = null;
        if (depth > 8 || ++nodes > 4096 || !TryReadMmdbControl(data, ref offset, out type, out var size))
        {
            type = 0;
            return false;
        }

        if (type == 1)
        {
            if (size < 0 || size >= data.Length - metadataStart)
            {
                return false;
            }

            var target = metadataStart + size;
            return TryDecodeMmdbValue(data, metadataStart, ref target, depth + 1, ref nodes, out type, out uintValue);
        }

        switch (type)
        {
            case 2: // UTF-8 string
                if (size > data.Length - offset || !Utf8.IsValid(data.Slice(offset, size))) return false;
                offset += size;
                return true;
            case 3: // Double
                if (size != 8 || offset + 8 > data.Length) return false;
                offset += 8;
                return true;
            case 4: // Bytes
                if (size > data.Length - offset) return false;
                offset += size;
                return true;
            case 5: // Uint16
                if (size > 2 || offset + size > data.Length) return false;
                uintValue = ReadBigEndianUint(data.Slice(offset, size));
                offset += size;
                return true;
            case 6: // Uint32
                if (size > 4 || offset + size > data.Length) return false;
                uintValue = ReadBigEndianUint(data.Slice(offset, size));
                offset += size;
                return true;
            case 7: // Map
                for (var i = 0; i < size; i++)
                {
                    if (!TryReadMmdbStringKey(data, metadataStart, ref offset, depth + 1, ref nodes, out _)
                        || !TryDecodeMmdbValue(data, metadataStart, ref offset, depth + 1, ref nodes, out _, out _))
                    {
                        return false;
                    }
                }

                return true;
            case 8: // Int32
                if (size > 4 || offset + size > data.Length) return false;
                offset += size;
                return true;
            case 9: // Uint64
                if (size > 8 || offset + size > data.Length) return false;
                offset += size;
                return true;
            case 10: // Uint128
                if (size > 16 || offset + size > data.Length) return false;
                offset += size;
                return true;
            case 11: // Array
                for (var i = 0; i < size; i++)
                {
                    if (!TryDecodeMmdbValue(data, metadataStart, ref offset, depth + 1, ref nodes, out _, out _))
                    {
                        return false;
                    }
                }

                return true;
            case 13: // End marker
                return size == 0;
            case 14: // Boolean
                return true;
            case 15: // Float
                if (size != 4 || offset + 4 > data.Length) return false;
                offset += 4;
                return true;
            default:
                return false;
        }
    }

    private static uint ReadBigEndianUint(ReadOnlySpan<byte> bytes)
    {
        uint value = 0;
        foreach (var b in bytes)
        {
            value = (value << 8) | b;
        }

        return value;
    }

    private static UnitResult VerifyV2RayDat(GeodataKind kind, ReadOnlySpan<byte> bytes)
    {
        // GeoIPList / GeoSiteList protobufs consist strictly of repeated field 1 length-delimited records (tag 0x0A),
        // every nested field inside each record is validated completely to exact EOF, and at least one "CN" entry
        // must be present because upstream mihomo v1.19.35 (component/geodata/utils.go) verifies both datasets by
        // loading the "cn" matcher and triggers a privileged download if "cn" is missing or fails to compile.
        var offset = 0;
        var records = 0;
        var hasCnEntry = false;
        while (offset < bytes.Length)
        {
            if (bytes[offset++] != 0x0A)
            {
                return new SecurityViolationError("Geodata protobuf contains an unexpected top-level wire tag.");
            }

            if (!TryReadVarint32(bytes, ref offset, out var length) || length == 0 || length > bytes.Length - offset)
            {
                return new SecurityViolationError("Geodata protobuf contains an invalid or truncated record length.");
            }

            var entry = bytes.Slice(offset, (int)length);
            var validEntry = kind == GeodataKind.GeoIp
                ? VerifyGeoIpEntry(entry, out var isCn)
                : VerifyGeoSiteEntry(entry, out isCn);
            if (!validEntry)
            {
                return new SecurityViolationError("Geodata protobuf entry contains invalid or corrupted fields.");
            }

            hasCnEntry |= isCn;
            offset += (int)length;
            records++;
        }

        if (records == 0)
        {
            return new SecurityViolationError("Geodata protobuf contains no entries.");
        }

        return hasCnEntry
            ? UnitResult.Success()
            : new SecurityViolationError("Geodata protobuf is missing the CN entry required by mihomo verification.");
    }

    private static bool IsCnCode(ReadOnlySpan<byte> code) =>
        code.Length == 2
        && (code[0] is (byte)'C' or (byte)'c')
        && (code[1] is (byte)'N' or (byte)'n');

    private static bool VerifyGeoIpEntry(ReadOnlySpan<byte> entry, out bool isCn)
    {
        var offset = 0;
        var hasCode = false;
        isCn = false;
        while (offset < entry.Length)
        {
            if (!TryReadVarint32(entry, ref offset, out var tag)) return false;
            var field = tag >> 3;
            var wire = tag & 0x7;
            switch (field, wire)
            {
                case (1u, 2u): // string country_code
                    if (!TryReadLengthDelimited(entry, ref offset, out var code) || code.IsEmpty || !Utf8.IsValid(code)) return false;
                    hasCode = true;
                    isCn = IsCnCode(code);
                    break;
                case (2u, 2u): // repeated CIDR
                    if (!TryReadLengthDelimited(entry, ref offset, out var cidr) || !VerifyCidrMessage(cidr)) return false;
                    break;
                case (3u, 0u): // bool reverse_match
                    if (!TryReadVarint64(entry, ref offset, out var rev) || rev > 1) return false;
                    break;
                case (4u, 2u): // optional bytes resource_hash
                    if (!TryReadLengthDelimited(entry, ref offset, out _)) return false;
                    break;
                case (5u, 2u): // optional string code
                    if (!TryReadLengthDelimited(entry, ref offset, out var alias) || !Utf8.IsValid(alias)) return false;
                    break;
                default:
                    return false;
            }
        }

        return hasCode;
    }

    private static bool VerifyCidrMessage(ReadOnlySpan<byte> cidr)
    {
        var offset = 0;
        var ipLen = 0;
        uint prefix = 0;
        while (offset < cidr.Length)
        {
            if (!TryReadVarint32(cidr, ref offset, out var tag)) return false;
            switch (tag >> 3, tag & 0x7)
            {
                case (1u, 2u): // bytes ip (4 or 16 bytes)
                    if (!TryReadLengthDelimited(cidr, ref offset, out var ip) || ip.Length is not (4 or 16)) return false;
                    ipLen = ip.Length;
                    break;
                case (2u, 0u): // uint32 prefix
                    if (!TryReadVarint32(cidr, ref offset, out prefix) || prefix > 128) return false;
                    break;
                default:
                    return false;
            }
        }

        return ipLen is 4 or 16 && prefix <= (uint)(ipLen * 8);
    }

    private static bool VerifyGeoSiteEntry(ReadOnlySpan<byte> entry, out bool isCn)
    {
        var offset = 0;
        var hasCode = false;
        isCn = false;
        while (offset < entry.Length)
        {
            if (!TryReadVarint32(entry, ref offset, out var tag)) return false;
            switch (tag >> 3, tag & 0x7)
            {
                case (1u, 2u): // string country_code
                    if (!TryReadLengthDelimited(entry, ref offset, out var code) || code.IsEmpty || !Utf8.IsValid(code)) return false;
                    hasCode = true;
                    isCn = IsCnCode(code);
                    break;
                case (2u, 2u): // repeated Domain
                    if (!TryReadLengthDelimited(entry, ref offset, out var domain) || !VerifyDomainMessage(domain)) return false;
                    break;
                case (3u, 2u): // optional bytes resource_hash
                    if (!TryReadLengthDelimited(entry, ref offset, out _)) return false;
                    break;
                case (4u, 2u): // optional string code
                    if (!TryReadLengthDelimited(entry, ref offset, out var alias) || !Utf8.IsValid(alias)) return false;
                    break;
                default:
                    return false;
            }
        }

        return hasCode;
    }

    private static bool VerifyDomainMessage(ReadOnlySpan<byte> domain)
    {
        var offset = 0;
        uint domainType = 0;
        var valueSlice = ReadOnlySpan<byte>.Empty;
        while (offset < domain.Length)
        {
            if (!TryReadVarint32(domain, ref offset, out var tag)) return false;
            switch (tag >> 3, tag & 0x7)
            {
                case (1u, 0u): // Domain.Type enum (0=Plain, 1=Regex, 2=Domain, 3=Full)
                    if (!TryReadVarint32(domain, ref offset, out domainType) || domainType > 3) return false;
                    break;
                case (2u, 2u): // string value
                    if (!TryReadLengthDelimited(domain, ref offset, out valueSlice) || !Utf8.IsValid(valueSlice)) return false;
                    break;
                case (3u, 2u): // repeated Attribute
                    if (!TryReadLengthDelimited(domain, ref offset, out var attr) || !VerifyAttributeMessage(attr)) return false;
                    break;
                default:
                    return false;
            }
        }

        if (domainType is 2u or 3u)
        {
            return IsValidGeoSiteDomain(valueSlice);
        }

        if (domainType == 1u && !valueSlice.IsEmpty)
        {
            return IsValidGoRe2Regex(Encoding.UTF8.GetString(valueSlice));
        }

        return true;
    }

    private static bool IsValidGeoSiteDomain(ReadOnlySpan<byte> value)
    {
        // Matches mihomo trie.DomainSet validation: nonempty, no leading/trailing dot, no empty labels, no control/whitespace.
        if (value.IsEmpty || value[0] == (byte)'.' || value[^1] == (byte)'.')
        {
            return false;
        }

        byte prev = 0;
        foreach (var b in value)
        {
            if (b <= 0x20 || b == 0x7F || (b == (byte)'.' && prev == (byte)'.'))
            {
                return false;
            }

            prev = b;
        }

        return true;
    }

    private static bool IsValidGoRe2Regex(string pattern)
    {
        // Reject PCRE-only constructs that Go's RE2 regexp.Compile rejects (lookarounds, atomic groups, backreferences).
        if (pattern.Contains("(?", StringComparison.Ordinal))
        {
            if (pattern.Contains("(?=", StringComparison.Ordinal)
                || pattern.Contains("(?!", StringComparison.Ordinal)
                || pattern.Contains("(?<=", StringComparison.Ordinal)
                || pattern.Contains("(?<!", StringComparison.Ordinal)
                || pattern.Contains("(?>", StringComparison.Ordinal))
            {
                return false;
            }
        }

        try
        {
            _ = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(50));
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool VerifyAttributeMessage(ReadOnlySpan<byte> attr)
    {
        var offset = 0;
        while (offset < attr.Length)
        {
            if (!TryReadVarint32(attr, ref offset, out var tag)) return false;
            switch (tag >> 3, tag & 0x7)
            {
                case (1u, 2u): // string key
                    if (!TryReadLengthDelimited(attr, ref offset, out var key) || !Utf8.IsValid(key)) return false;
                    break;
                case (2u, 0u): // bool bool_value
                    if (!TryReadVarint64(attr, ref offset, out var b) || b > 1) return false;
                    break;
                case (3u, 0u): // int64 int_value
                    if (!TryReadVarint64(attr, ref offset, out _)) return false;
                    break;
                default:
                    return false;
            }
        }

        return true;
    }

    private static bool TryReadLengthDelimited(ReadOnlySpan<byte> data, scoped ref int offset, out ReadOnlySpan<byte> slice)
    {
        slice = default;
        if (!TryReadVarint32(data, ref offset, out var len) || len > data.Length - offset)
        {
            return false;
        }

        slice = data.Slice(offset, (int)len);
        offset += (int)len;
        return true;
    }

    private static bool TryReadVarint32(ReadOnlySpan<byte> data, ref int offset, out uint value)
    {
        value = 0;
        var shift = 0;
        while (offset < data.Length && shift < 35)
        {
            var b = data[offset++];
            value |= (uint)(b & 0x7F) << shift;
            if ((b & 0x80) == 0)
            {
                return true;
            }

            shift += 7;
        }

        return false;
    }

    private static bool TryReadVarint64(ReadOnlySpan<byte> data, ref int offset, out ulong value)
    {
        value = 0;
        var shift = 0;
        while (offset < data.Length && shift < 70)
        {
            var b = data[offset++];
            value |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0)
            {
                return true;
            }

            shift += 7;
        }

        return false;
    }

    public static bool IsGeodataModeEnabled(string yaml)
    {
        ArgumentNullException.ThrowIfNull(yaml);
        using var lines = new StringReader(yaml);
        while (lines.ReadLine() is { } raw)
        {
            if (raw.Length == 0 || raw[0] == ' ' || raw[0] == '#')
            {
                continue;
            }

            var line = raw.AsSpan().TrimEnd();
            var colon = FindMappingColon(line);
            if (colon < 0)
            {
                continue;
            }

            var rawKey = line[..colon].Trim();
            var key = MihomoConfigVerifier.TryDecodeScalarValue(rawKey, out var decodedKey)
                ? decodedKey
                : rawKey.ToString();
            if (!string.Equals(key, "geodata-mode", StringComparison.Ordinal))
            {
                continue;
            }

            var rawVal = StripUnquotedComment(line[(colon + 1)..].Trim());
            var val = MihomoConfigVerifier.TryDecodeScalarValue(rawVal, out var decodedVal)
                ? decodedVal
                : rawVal.ToString();
            return IsTrue(val);
        }

        return false;
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Extracts all rule-provider file paths declared in compiled YAML so Root can inspect every classical provider
    // for GEOIP/GEOSITE/IP-ASN geodata dependencies before offline validation, launch, or hot reload.
    public static IReadOnlyList<string> ReferencedRuleProviderPaths(string yaml)
    {
        ArgumentNullException.ThrowIfNull(yaml);
        var paths = new List<string>();
        var inRuleProviders = false;
        using var lines = new StringReader(yaml);
        while (lines.ReadLine() is { } raw)
        {
            var indent = 0;
            while (indent < raw.Length && raw[indent] == ' ')
            {
                indent++;
            }

            var line = raw.AsSpan(indent).TrimEnd();
            if (line.IsEmpty || line[0] == '#')
            {
                continue;
            }

            var colon = FindMappingColon(line);
            if (colon < 0)
            {
                if (indent == 0)
                {
                    inRuleProviders = false;
                }

                continue;
            }

            var rawKey = line[..colon].Trim();
            var key = MihomoConfigVerifier.TryDecodeScalarValue(rawKey, out var decodedKey)
                ? decodedKey
                : rawKey.ToString();
            if (indent == 0)
            {
                inRuleProviders = string.Equals(key, "rule-providers", StringComparison.Ordinal);
                continue;
            }

            if (inRuleProviders && indent == 4 && string.Equals(key, "path", StringComparison.Ordinal))
            {
                var rawVal = StripUnquotedComment(line[(colon + 1)..].Trim());
                var val = MihomoConfigVerifier.TryDecodeScalarValue(rawVal, out var decodedVal)
                    ? decodedVal
                    : rawVal.ToString();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    paths.Add(val);
                }
            }
        }

        return paths;
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Upstream mihomo v1.19.35 parses classical rule-provider entries through the general rule parser, where
    // GEOIP/SRC-GEOIP/GEOSITE/IP-ASN/SRC-IP-ASN initialize geodata and trigger privileged downloads if absent.
    public static IReadOnlyList<MihomoGeodataAsset> RequiredAssetsForRuleProvider(
        string fileName,
        ReadOnlySpan<byte> payload,
        bool geodataMode)
    {
        if (payload.IsEmpty || !Utf8.IsValid(payload))
        {
            return [];
        }

        var isYaml = fileName.EndsWith(".yaml", StringComparison.Ordinal);
        var isTxt = fileName.EndsWith(".txt", StringComparison.Ordinal);
        if (!isYaml && !isTxt)
        {
            return [];
        }

        var geoIp = false;
        var geoSite = false;
        var asn = false;
        var text = Encoding.UTF8.GetString(payload);
        using var lines = new StringReader(text);
        while (lines.ReadLine() is { } raw)
        {
            var trimmed = raw.AsSpan().Trim();
            if (trimmed.IsEmpty || trimmed[0] == '#')
            {
                continue;
            }

            string entry;
            if (isYaml)
            {
                if (!trimmed.StartsWith("- ", StringComparison.Ordinal))
                {
                    continue;
                }

                var rawItem = StripUnquotedComment(trimmed[2..].Trim());
                entry = MihomoConfigVerifier.TryDecodeScalarValue(rawItem, out var decoded)
                    ? decoded
                    : rawItem.ToString();
            }
            else
            {
                entry = trimmed.ToString();
            }

            ScanRuleExpressionForGeodata(entry, ref geoIp, ref geoSite, ref asn);
        }

        var assets = new List<MihomoGeodataAsset>(3);
        if (geoIp)
        {
            assets.Add(geodataMode ? All[1] : All[0]);
        }

        if (geoSite)
        {
            assets.Add(All[2]);
        }

        if (asn)
        {
            assets.Add(All[3]);
        }

        return assets;
    }

    // Match upstream mihomo rules/common/base.go trimming of comma-separated fields and logical sub-expressions.
    private static void ScanRuleExpressionForGeodata(string ruleExpression, ref bool geoIp, ref bool geoSite, ref bool asn)
    {
        var span = ruleExpression.AsSpan();
        var start = 0;
        for (var i = 0; i <= span.Length; i++)
        {
            if (i < span.Length && span[i] is not (',' or '(' or ')'))
            {
                continue;
            }

            var token = span[start..i].Trim();
            start = i + 1;
            if (token.IsEmpty)
            {
                continue;
            }

            if (token.Equals("GEOIP", StringComparison.OrdinalIgnoreCase)
                || token.Equals("SRC-GEOIP", StringComparison.OrdinalIgnoreCase))
            {
                geoIp = true;
            }
            else if (token.Equals("GEOSITE", StringComparison.OrdinalIgnoreCase)
                || token.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase))
            {
                geoSite = true;
            }
            else if (token.Equals("IP-ASN", StringComparison.OrdinalIgnoreCase)
                || token.Equals("SRC-IP-ASN", StringComparison.OrdinalIgnoreCase))
            {
                asn = true;
            }
        }
    }

    public static MihomoGeodataAsset? Find(GeodataKind kind) => kind switch
    {
        GeodataKind.CountryMmdb => All[0],
        GeodataKind.GeoIp => All[1],
        GeodataKind.GeoSite => All[2],
        GeodataKind.AsnMmdb => All[3],
        _ => null,
    };

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Decode YAML scalars (including \x / \u escapes) within their section scope to identify every
    // local geodata asset mihomo will read under -d before launching validation or the engine.
    public static IReadOnlyList<MihomoGeodataAsset> RequiredAssets(string yaml)
    {
        ArgumentNullException.ThrowIfNull(yaml);

        var dataMode = false;
        var geoIp = false;
        var geoSite = false;
        var asn = false;
        string? topSection = null;
        string? dnsSubSection = null;
        var inFallbackGeoSiteSeq = false;
        var fallbackGeoSiteIndent = 0;

        using var lines = new StringReader(yaml);
        while (lines.ReadLine() is { } raw)
        {
            var indent = 0;
            while (indent < raw.Length && raw[indent] == ' ')
            {
                indent++;
            }

            var line = raw.AsSpan(indent).TrimEnd();
            if (line.IsEmpty || line[0] == '#')
            {
                continue;
            }

            if (indent == 0 && !line.StartsWith("- ", StringComparison.Ordinal))
            {
                topSection = null;
                dnsSubSection = null;
                inFallbackGeoSiteSeq = false;
            }
            else if (inFallbackGeoSiteSeq && indent <= fallbackGeoSiteIndent && !line.StartsWith("- ", StringComparison.Ordinal))
            {
                inFallbackGeoSiteSeq = false;
            }

            if (line.StartsWith("- ", StringComparison.Ordinal))
            {
                var rawItem = StripUnquotedComment(line[2..].Trim());
                var decodedItem = MihomoConfigVerifier.TryDecodeScalarValue(rawItem, out var unescaped)
                    ? unescaped
                    : rawItem.ToString();

                if (inFallbackGeoSiteSeq)
                {
                    if (!string.IsNullOrWhiteSpace(decodedItem))
                    {
                        geoSite = true;
                    }

                    continue;
                }

                if (topSection is "rules" or "dns")
                {
                    // Covers leaf rules, nested AND/OR/NOT expressions, and DNS policy/filter entries.
                    ScanRuleExpressionForGeodata(decodedItem, ref geoIp, ref geoSite, ref asn);
                }

                continue;
            }

            var colon = FindMappingColon(line);
            if (colon < 0)
            {
                continue;
            }

            var rawKey = line[..colon].Trim();
            var key = MihomoConfigVerifier.TryDecodeScalarValue(rawKey, out var decodedKey)
                ? decodedKey
                : rawKey.ToString();
            var rawVal = StripUnquotedComment(line[(colon + 1)..].Trim());
            var val = MihomoConfigVerifier.TryDecodeScalarValue(rawVal, out var decodedVal)
                ? decodedVal
                : rawVal.ToString();

            if (indent == 0)
            {
                topSection = key;
                if (string.Equals(key, "geodata-mode", StringComparison.Ordinal))
                {
                    dataMode = IsTrue(val);
                }

                continue;
            }

            if (string.Equals(topSection, "dns", StringComparison.Ordinal))
            {
                if (indent == 2)
                {
                    dnsSubSection = key;
                    continue;
                }

                if (string.Equals(dnsSubSection, "fallback-filter", StringComparison.Ordinal))
                {
                    if (string.Equals(key, "geoip", StringComparison.Ordinal))
                    {
                        geoIp |= IsTrue(val);
                    }
                    else if (string.Equals(key, "geosite", StringComparison.Ordinal))
                    {
                        if (rawVal.IsEmpty)
                        {
                            inFallbackGeoSiteSeq = true;
                            fallbackGeoSiteIndent = indent;
                        }
                        else if (!rawVal.SequenceEqual("[]"))
                        {
                            geoSite = true;
                        }
                    }
                }
            }
        }

        var assets = new List<MihomoGeodataAsset>(3);
        if (geoIp || dataMode)
        {
            assets.Add(dataMode ? All[1] : All[0]);
        }

        if (geoSite)
        {
            assets.Add(All[2]);
        }

        if (asn)
        {
            assets.Add(All[3]);
        }

        return assets;
    }

    private static bool IsTrue(string value) =>
        value.Equals("true", StringComparison.OrdinalIgnoreCase)
        || value.Equals("yes", StringComparison.OrdinalIgnoreCase)
        || value.Equals("on", StringComparison.OrdinalIgnoreCase);

    private static int FindMappingColon(ReadOnlySpan<char> line)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (inDouble)
            {
                if (ch == '\\' && i + 1 < line.Length)
                {
                    i++;
                }
                else if (ch == '"')
                {
                    inDouble = false;
                }

                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    if (i + 1 < line.Length && line[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        inSingle = false;
                    }
                }

                continue;
            }

            if (ch == '"')
            {
                inDouble = true;
            }
            else if (ch == '\'')
            {
                inSingle = true;
            }
            else if (ch == ':' && (i + 1 == line.Length || line[i + 1] == ' '))
            {
                return i;
            }
        }

        return -1;
    }

    private static ReadOnlySpan<char> StripUnquotedComment(ReadOnlySpan<char> value)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (inDouble)
            {
                if (ch == '\\' && i + 1 < value.Length)
                {
                    i++;
                }
                else if (ch == '"')
                {
                    inDouble = false;
                }

                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    if (i + 1 < value.Length && value[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        inSingle = false;
                    }
                }

                continue;
            }

            if (ch == '"')
            {
                inDouble = true;
            }
            else if (ch == '\'')
            {
                inSingle = true;
            }
            else if (ch == '#' && (i == 0 || value[i - 1] == ' '))
            {
                return value[..i].TrimEnd();
            }
        }

        return value;
    }
}
