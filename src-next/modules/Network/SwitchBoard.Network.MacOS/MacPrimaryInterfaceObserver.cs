using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>Reads the current global service, effective DNS servers and primary link state.</summary>
public sealed partial class MacPrimaryInterfaceObserver(TimeProvider clock) : IPrimaryInterfaceObserver
{
    private const string SystemConfiguration = "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration";
    private const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const uint Utf8 = 0x08000100;
    private const int NoKey = 1004;
    private const int MaxServers = 64;
    private const int MaxText = 128;

    public ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return ValueTask.FromResult<Result<PrimaryInterfaceSnapshot>>(Observe(cancellationToken));
        }
        catch (Exception ex) when (ex is InvalidDataException or DllNotFoundException or EntryPointNotFoundException)
        {
            return ValueTask.FromResult<Result<PrimaryInterfaceSnapshot>>(
                new UnavailableError("Could not read the primary network interface."));
        }
    }

    private PrimaryInterfaceSnapshot Observe(CancellationToken cancellationToken)
    {
        var name = CreateString("SwitchBoard.Network");
        nint store = 0, ipv4 = 0, dns = 0, link = 0;
        try
        {
            store = SCDynamicStoreCreate(0, name, 0, 0);
            if (store == 0)
            {
                throw new InvalidDataException();
            }

            ipv4 = CopyDictionary(store, "State:/Network/Global/IPv4");
            var iface = ReadText(Value(ipv4, "PrimaryInterface"));
            var service = ReadText(Value(ipv4, "PrimaryService"));
            cancellationToken.ThrowIfCancellationRequested();
            dns = CopyDictionary(store, "State:/Network/Global/DNS");
            var servers = ReadServers(Value(dns, "ServerAddresses"));
            if (iface is not null)
            {
                // SECURITY INVARIANT: only one interface-name component can enter this read-only key.
                if (!NetworkInterfaceName.Create(iface).TryGetValue(out var interfaceName))
                {
                    throw new InvalidDataException();
                }

                link = CopyDictionary(store, $"State:/Network/Interface/{interfaceName.Value}/Link");
            }

            var active = Value(link, "Active");
            if (active != 0 && CFGetTypeID(active) != CFBooleanGetTypeID())
            {
                throw new InvalidDataException();
            }

            cancellationToken.ThrowIfCancellationRequested();
            return new(clock.GetUtcNow(), iface, service, active != 0 && CFBooleanGetValue(active) != 0, servers);
        }
        finally
        {
            Release(link);
            Release(dns);
            Release(ipv4);
            Release(store);
            Release(name);
        }
    }

    private static nint CopyDictionary(nint store, string path)
    {
        var key = CreateString(path);
        nint copy = 0;
        try
        {
            copy = SCDynamicStoreCopyValue(store, key);
            if (copy == 0)
            {
                return SCError() == NoKey ? 0 : throw new InvalidDataException();
            }

            if (CFGetTypeID(copy) != CFDictionaryGetTypeID())
            {
                throw new InvalidDataException();
            }

            var owned = copy;
            copy = 0; // Ownership passes to Observe.
            return owned;
        }
        finally
        {
            Release(copy);
            Release(key);
        }
    }

    // Get results are borrowed from the copied dictionary and remain valid until Observe releases it.
    private static nint Value(nint dictionary, string property)
    {
        if (dictionary == 0)
        {
            return 0;
        }

        var key = CreateString(property);
        try
        {
            return CFDictionaryGetValue(dictionary, key);
        }
        finally
        {
            Release(key);
        }
    }

    private static string[] ReadServers(nint value)
    {
        if (value == 0)
        {
            return [];
        }

        if (CFGetTypeID(value) != CFArrayGetTypeID())
        {
            throw new InvalidDataException();
        }

        var count = CFArrayGetCount(value);
        if (count is < 0 or > MaxServers)
        {
            throw new InvalidDataException();
        }

        var servers = new string[count];
        for (var i = 0; i < servers.Length; i++)
        {
            var address = ReadText(CFArrayGetValueAtIndex(value, i));
            if (address is null || !IPAddress.TryParse(address, out _))
            {
                throw new InvalidDataException();
            }

            servers[i] = address;
        }

        return servers;
    }

    private static string? ReadText(nint value)
    {
        if (value == 0)
        {
            return null;
        }

        if (CFGetTypeID(value) != CFStringGetTypeID())
        {
            throw new InvalidDataException();
        }

        var length = CFStringGetLength(value);
        Span<byte> buffer = stackalloc byte[MaxText + 1];
        if (length is < 1 or > MaxText || CFStringGetCString(value, buffer, buffer.Length, Utf8) == 0)
        {
            throw new InvalidDataException();
        }

        var text = Encoding.UTF8.GetString(buffer[..buffer.IndexOf((byte)0)]);
        return text.Length == length && !text.Any(char.IsControl) ? text : throw new InvalidDataException();
    }

    private static nint CreateString(string text)
    {
        var value = CFStringCreateWithCString(0, text, Utf8);
        return value != 0 ? value : throw new InvalidDataException();
    }

    private static void Release(nint value)
    {
        if (value != 0)
        {
            CFRelease(value);
        }
    }

    [LibraryImport(SystemConfiguration)]
    private static partial nint SCDynamicStoreCreate(nint allocator, nint name, nint callback, nint context);

    [LibraryImport(SystemConfiguration)]
    private static partial nint SCDynamicStoreCopyValue(nint store, nint key);

    [LibraryImport(SystemConfiguration)]
    private static partial int SCError();

    [LibraryImport(CoreFoundation)]
    private static partial void CFRelease(nint value);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFGetTypeID(nint value);

    [LibraryImport(CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint CFStringCreateWithCString(nint allocator, string text, uint encoding);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFStringGetTypeID();

    [LibraryImport(CoreFoundation)]
    private static partial nint CFStringGetLength(nint value);

    [LibraryImport(CoreFoundation)]
    private static partial byte CFStringGetCString(nint value, Span<byte> buffer, nint size, uint encoding);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(CoreFoundation)]
    private static partial nint CFDictionaryGetValue(nint dictionary, nint key);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFArrayGetTypeID();

    [LibraryImport(CoreFoundation)]
    private static partial nint CFArrayGetCount(nint array);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFArrayGetValueAtIndex(nint array, nint index);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFBooleanGetTypeID();

    [LibraryImport(CoreFoundation)]
    private static partial byte CFBooleanGetValue(nint value);
}
