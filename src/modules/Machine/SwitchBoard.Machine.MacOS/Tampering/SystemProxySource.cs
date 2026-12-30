using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal sealed class SystemProxySource(
    IRunningMacOsVersionProvider versionProvider,
    string file = "/Library/Preferences/SystemConfiguration/preferences.plist")
    : WatchedSetSource(versionProvider, WatchedSet.SystemProxy, "/Library/Preferences/SystemConfiguration/preferences.plist")
{
    private static readonly string[] Fields =
    [
        "HTTPEnable", "HTTPProxy", "HTTPPort", "HTTPSEnable", "HTTPSProxy", "HTTPSPort",
        "SOCKSEnable", "SOCKSProxy", "SOCKSPort", "ProxyAutoConfigEnable", "ProxyAutoConfigURLString",
        "ProxyAutoDiscoveryEnable", "ExceptionsList", "ExcludeSimpleHostnames",
    ];

    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        var read = WatchedProperties.Read(file);
        if (read.IsFailure)
        {
            return read.Error;
        }

        if (read.Value["NetworkServices"] is not PropertyListDictionary services)
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "The preferences have no NetworkServices dictionary.");
        }

        foreach (var (id, entry) in services.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (entry is not PropertyListDictionary service)
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "A network service is not a dictionary.");
            }

            if (service["Proxies"] is null)
            {
                continue;
            }

            if (service["Proxies"] is not PropertyListDictionary proxies || !Guid.TryParseExact(id, "D", out _)
                || service["UserDefinedName"] is not (null or PropertyListText))
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "A service has an invalid UUID, name or proxy dictionary.");
            }

            var fields = WatchedProperties.Select(proxies, Fields);
            if (service["UserDefinedName"] is { } name)
            {
                fields.Add("UserDefinedName", name);
            }

            var added = WatchedProperties.Add(members, $"service/{id}", fields, DescribeProxy(fields));
            if (added.IsFailure)
            {
                return added;
            }
        }

        return UnitResult.Success();
    }

    private static string DescribeProxy(IReadOnlyDictionary<string, PropertyListValue> fields)
    {
        var active = new List<string>(5);
        if (IsEnabled(fields, "HTTPEnable"))
        {
            active.Add(FormatEndpoint("HTTP", fields, "HTTPProxy", "HTTPPort"));
        }

        if (IsEnabled(fields, "HTTPSEnable"))
        {
            active.Add(FormatEndpoint("HTTPS", fields, "HTTPSProxy", "HTTPSPort"));
        }

        if (IsEnabled(fields, "SOCKSEnable"))
        {
            active.Add(FormatEndpoint("SOCKS", fields, "SOCKSProxy", "SOCKSPort"));
        }

        if (IsEnabled(fields, "ProxyAutoConfigEnable"))
        {
            active.Add("PAC enabled");
        }

        if (IsEnabled(fields, "ProxyAutoDiscoveryEnable"))
        {
            active.Add("Auto-discovery");
        }

        var summary = active.Count > 0 ? string.Join(", ", active) : "No proxy";
        return fields.GetValueOrDefault("UserDefinedName") is PropertyListText { Value: var raw }
            && !string.IsNullOrWhiteSpace(raw)
            ? $"{raw.Trim()} · {summary}"
            : summary;
    }

    private static bool IsEnabled(IReadOnlyDictionary<string, PropertyListValue> fields, string key) =>
        fields.GetValueOrDefault(key) is PropertyListInteger { Value: not 0 } or PropertyListBoolean { Value: true };

    private static string FormatEndpoint(
        string label,
        IReadOnlyDictionary<string, PropertyListValue> fields,
        string hostKey,
        string portKey)
    {
        var host = fields.GetValueOrDefault(hostKey) is PropertyListText { Value: var rawHost }
            && !string.IsNullOrWhiteSpace(rawHost)
            ? rawHost.Trim()
            : null;
        if (host is null || host.Contains('@') || host.Contains('/'))
        {
            return $"{label} enabled";
        }

        var formattedHost = host.Contains(':') ? $"[{host}]" : host;
        return fields.GetValueOrDefault(portKey) is PropertyListInteger { Value: var port }
            ? $"{label} {formattedHost}:{port.ToString(CultureInfo.InvariantCulture)}"
            : $"{label} {formattedHost}";
    }
}
