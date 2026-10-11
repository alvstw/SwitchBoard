using System.Text.Json;

namespace SwitchBoard.Installer.Engine;

/// <summary>
/// The settings that make the engine work on this machine, as the engine itself reports them. An installation
/// is only accepted if the engine reports the same values after the takeover as it did before.
/// </summary>
public static class EngineFingerprint
{
    private const string InterfaceName = "interface-name";
    private const string DetectsInterface = "tun.auto-detect-interface";

    // The tunnel's device name is left out on purpose: it is assigned each time the engine starts.
    private static readonly string[] Settings =
    [
        "port", "socks-port", "redir-port", "tproxy-port", "mixed-port",
        "allow-lan", "bind-address", "mode", "log-level", "ipv6", "interface-name",
        "find-process-mode", "sniffing", "unified-delay", "tcp-concurrent",
        "tun.enable", "tun.stack", "tun.dns-hijack", "tun.auto-route", "tun.auto-detect-interface", "tun.inet4-address",
    ];

    /// <summary>Reduces what the engine reports to the settings that must not change, as comparable text.</summary>
    public static IReadOnlyDictionary<string, string> Read(JsonElement configs)
    {
        var values = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var setting in Settings)
        {
            var element = configs;
            var found = true;
            foreach (var part in setting.Split('.'))
            {
                if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(part, out element))
                {
                    found = false;
                    break;
                }
            }

            values[setting] = found ? element.GetRawText() : "(absent)";
        }

        return values;
    }

    /// <summary>Lists every setting whose value differs, as "name: before -> after". Empty means the engine is unchanged.</summary>
    public static IReadOnlyList<string> Differences(
        IReadOnlyDictionary<string, string> before,
        IReadOnlyDictionary<string, string> after)
    {
        // An engine that picks its own outbound interface reports the one it found on the network at that
        // moment. That is an observation, like the tunnel's device name, and differs between Wi-Fi and a cable.
        var picksInterface = before.GetValueOrDefault(DetectsInterface) == "true" && after.GetValueOrDefault(DetectsInterface) == "true";

        return
        [
            .. before.Keys.Union(after.Keys).Order(StringComparer.Ordinal)
                .Where(setting => !(picksInterface && setting == InterfaceName))
                .Select(setting => (Setting: setting, Before: before.GetValueOrDefault(setting, "(absent)"), After: after.GetValueOrDefault(setting, "(absent)")))
                .Where(change => change.Before != change.After)
                .Select(change => $"{change.Setting}: {change.Before} -> {change.After}"),
        ];
    }
}
