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

            var added = WatchedProperties.Add(members, $"service/{id}", fields);
            if (added.IsFailure)
            {
                return added;
            }
        }

        return UnitResult.Success();
    }
}
