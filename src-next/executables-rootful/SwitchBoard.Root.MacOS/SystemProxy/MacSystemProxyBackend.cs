using System.Runtime.InteropServices;
using SwitchBoard.Root.MacOS.Native;
using static SwitchBoard.Root.MacOS.Native.DarwinNative;

namespace SwitchBoard.Root.MacOS.SystemProxy;

public sealed class MacSystemProxyBackend : ISystemProxyBackend
{
    private nint _preferences;
    private readonly Lock _gate = new();

    private nint Preferences => _preferences != 0 ? _preferences : throw new InvalidOperationException("Preferences are not locked.");

    public void Lock()
    {
        lock (_gate)
        {
            if (_preferences != 0)
            {
                throw new IOException("System preferences are busy.");
            }

            using var scope = new CoreFoundationScope();
            var prefs = SCPreferencesCreate(0, scope.Text("com.switchboard.root"), 0);
            if (prefs == 0)
            {
                throw new IOException("Could not open system preferences.");
            }

            if (SCPreferencesLock(prefs, 0) == 0)
            {
                CFRelease(prefs);
                throw new IOException("Could not acquire the system preferences lock.");
            }

            _preferences = prefs;
        }
    }

    public void Unlock()
    {
        lock (_gate)
        {
            var prefs = Preferences;
            _preferences = 0;
            try
            {
                if (SCPreferencesUnlock(prefs) == 0)
                {
                    throw new IOException("Could not unlock system preferences.");
                }
            }
            finally
            {
                CFRelease(prefs);
            }
        }
    }

    public IReadOnlyList<ProxyService> ListServices()
    {
        using var scope = new CoreFoundationScope();
        var sets = CoreFoundationScope.ReadDictionary(SCPreferencesGetValue(Preferences, scope.Text("Sets")));
        var services = new List<ProxyService>();
        foreach (var (location, set) in sets)
        {
            ValidateId(location);
            var network = scope.Get(set, "Network");
            if (network == 0)
            {
                continue;
            }

            var members = scope.Get(network, "Service");
            if (members == 0)
            {
                continue;
            }

            foreach (var id in CoreFoundationScope.ReadDictionary(members).Keys)
            {
                ValidateId(id);
                if (services.Count >= 256)
                {
                    throw new IOException("Too many network services.");
                }

                services.Add(new ProxyService(location, id));
            }
        }

        return services;
    }

    private static void ValidateId(string id)
    {
        if (id.Length is 0 or > 128 || id is "." or ".." ||
            id.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
        {
            throw new IOException("Invalid network preference identifier.");
        }
    }

    // Only direct NetworkServices entries can be changed. Do not follow a replacement preference link.
    private nint ServiceDictionary(CoreFoundationScope scope, ProxyService service)
    {
        ValidateId(service.LocationId);
        ValidateId(service.ServiceId);
        var sets = SCPreferencesGetValue(Preferences, scope.Text("Sets"));
        var set = scope.Get(sets, service.LocationId);
        var members = scope.Get(scope.Get(set, "Network"), "Service");
        var reference = scope.Get(members, service.ServiceId);
        var link = CoreFoundationScope.ReadText(scope.Get(reference, "__LINK__"));
        if (link != "/NetworkServices/" + service.ServiceId)
        {
            throw new IOException("Network service mapping changed.");
        }

        var all = SCPreferencesGetValue(Preferences, scope.Text("NetworkServices"));
        var dictionary = scope.Get(all, service.ServiceId);
        if (scope.Get(dictionary, "__LINK__") != 0)
        {
            throw new IOException("Unexpected network service link.");
        }

        var proxies = scope.Get(dictionary, "Proxies");
        if (proxies != 0 && scope.Get(proxies, "__LINK__") != 0)
        {
            throw new IOException("Unexpected proxy settings link.");
        }

        return proxies;
    }

    public ProxySettings? ReadProxySettings(ProxyService service)
    {
        using var scope = new CoreFoundationScope();
        var proxies = ServiceDictionary(scope, service);
        if (proxies == 0)
        {
            return null;
        }

        var values = new Dictionary<string, ProxyValue>(StringComparer.Ordinal);
        foreach (var (name, value) in CoreFoundationScope.ReadDictionary(proxies))
        {
            values.Add(name, ReadValue(scope, value));
        }

        return new ProxySettings(values);
    }

    private static ProxyValue ReadValue(CoreFoundationScope scope, nint value)
    {
        if (CFGetTypeID(value) == CFStringGetTypeID())
        {
            return new ProxyValue(Text: CoreFoundationScope.ReadText(value));
        }

        if (CoreFoundationScope.TryInteger(value, out var number))
        {
            return new ProxyValue(Number: number);
        }

        if (CFGetTypeID(value) == CFArrayGetTypeID() && CFArrayGetCount(value) is >= 0 and <= 1024)
        {
            var strings = new string[CFArrayGetCount(value)];
            for (var i = 0; i < strings.Length; i++)
            {
                var element = CFArrayGetValueAtIndex(value, i);
                if (CFGetTypeID(element) != CFStringGetTypeID())
                {
                    return PreservePropertyList(scope, value);
                }

                strings[i] = CoreFoundationScope.ReadText(element);
            }

            return new ProxyValue(Strings: strings);
        }

        return PreservePropertyList(scope, value);
    }

    private static ProxyValue PreservePropertyList(CoreFoundationScope scope, nint value)
    {
        var data = scope.Own(CFPropertyListCreateData(0, value, 200, 0, 0)); // kCFPropertyListBinaryFormat_v1_0
        var size = CFDataGetLength(data);
        if (size is <= 0 or > 262144)
        {
            throw new IOException("Proxy property exceeds its limit.");
        }

        var bytes = new byte[size];
        Marshal.Copy(CFDataGetBytePtr(data), bytes, 0, bytes.Length);
        return new ProxyValue(PropertyList: bytes);
    }

    public void WriteProxySettings(ProxyService service, ProxySettings? settings)
    {
        using var scope = new CoreFoundationScope();
        var existing = ServiceDictionary(scope, service);
        var path = scope.Text($"/NetworkServices/{service.ServiceId}/Proxies");
        if (settings is null)
        {
            if (existing != 0 && SCPreferencesPathRemoveValue(Preferences, path) == 0)
            {
                throw new IOException("Could not remove proxy settings.");
            }

            return;
        }

        var dictionary = scope.Dictionary();
        foreach (var (key, value) in settings.Values)
        {
            if (key == "__LINK__" || !value.IsValid)
            {
                throw new IOException("Invalid proxy setting.");
            }

            var native = value switch
            {
                { Text: { } text } => scope.Text(text),
                { Number: { } number } => scope.Number(number),
                { Strings: { } strings } => scope.Array(strings.Select(scope.Text).ToArray()),
                { PropertyList: { } bytes } => scope.Own(CFPropertyListCreateWithData(0,
                    scope.Own(CFDataCreate(0, bytes, bytes.Length)), 0, 0, 0)),
                _ => throw new IOException("Unsupported proxy property."),
            };
            scope.Set(dictionary, key, native);
        }

        if (SCPreferencesPathSetValue(Preferences, path, dictionary) == 0)
        {
            throw new IOException("Could not write proxy settings.");
        }
    }

    public void CommitAndApply()
    {
        if (SCPreferencesCommitChanges(Preferences) == 0 || SCPreferencesApplyChanges(Preferences) == 0)
        {
            throw new IOException("Could not commit and apply proxy preferences.");
        }

        // Discard cached values so verification observes the committed preferences.
        SCPreferencesSynchronize(Preferences);
    }
}
