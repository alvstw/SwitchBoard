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
        new(GeodataKind.CountryMmdb, "country.mmdb", "country.mmdb"),
        new(GeodataKind.GeoIp, "geoip.dat", "geoip.dat"),
        new(GeodataKind.GeoSite, "geosite.dat", "geosite.dat"),
        new(GeodataKind.AsnMmdb, "asn.mmdb", "GeoLite2-ASN.mmdb"),
    ];

    public static MihomoGeodataAsset? Find(GeodataKind kind) => kind switch
    {
        GeodataKind.CountryMmdb => All[0],
        GeodataKind.GeoIp => All[1],
        GeodataKind.GeoSite => All[2],
        GeodataKind.AsnMmdb => All[3],
        _ => null,
    };

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Identify every local geodata asset mihomo will read under -d before launching validation or the engine.
    public static IReadOnlyList<MihomoGeodataAsset> RequiredAssets(string yaml)
    {
        ArgumentNullException.ThrowIfNull(yaml);

        var dataMode = false;
        var geoIp = false;
        var geoSite = false;
        var asn = false;

        using var lines = new StringReader(yaml);
        while (lines.ReadLine() is { } raw)
        {
            var line = raw.AsSpan().Trim();
            if (line.StartsWith("- ", StringComparison.Ordinal))
            {
                // Includes nested conditions in AND / OR / NOT rules.
                geoIp |= line.Contains("GEOIP,", StringComparison.OrdinalIgnoreCase);
                geoSite |= line.Contains("GEOSITE,", StringComparison.OrdinalIgnoreCase)
                    || line.Contains("geosite:", StringComparison.OrdinalIgnoreCase);
                asn |= line.Contains("IP-ASN,", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon < 0)
            {
                continue;
            }

            var key = line[..colon].Trim().Trim("\"'");
            var value = line[(colon + 1)..];
            var comment = value.IndexOf('#');
            value = (comment < 0 ? value : value[..comment]).Trim().Trim("\"'");
            var enabled = value.Equals("true", StringComparison.OrdinalIgnoreCase)
                || value.Equals("yes", StringComparison.OrdinalIgnoreCase)
                || value.Equals("on", StringComparison.OrdinalIgnoreCase);

            if (key.SequenceEqual("geodata-mode"))
            {
                dataMode = enabled;
            }
            else if (key.SequenceEqual("geoip"))
            {
                geoIp |= enabled;
            }
            else if (key.SequenceEqual("geosite"))
            {
                geoSite |= !value.SequenceEqual("[]");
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
}
