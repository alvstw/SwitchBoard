using System.Globalization;
using System.Runtime.InteropServices;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>An entry the system's configuration keeps for a service.</summary>
internal enum StoreEntity
{
    /// <summary>What the service's IPv4 configuration came to: its router, and what the system resolved for that router.</summary>
    IPv4 = 1,

    /// <summary>The service's DHCP lease.</summary>
    Dhcp = 2,
}

/// <summary>A value that is read out of an entry.</summary>
internal enum StoreKey
{
    /// <summary>In the entry for IPv4 as a whole: which service is the primary one.</summary>
    PrimaryService = 1,

    /// <summary>In a service's entry for IPv4: the interface of the service.</summary>
    InterfaceName = 2,

    /// <summary>In a service's entry for IPv4: the hardware address the system resolved for the router.</summary>
    ResolvedHardwareAddress = 3,

    /// <summary>In a service's entry for IPv4: the address that hardware address was resolved for.</summary>
    ResolvedAddress = 4,
}

/// <summary>What copying an entry out of the system's configuration came to.</summary>
/// <param name="Reference">The entry, which is the caller's to release, or zero when nothing was handed over.</param>
/// <param name="Status">Why nothing was handed over, as the system's configuration numbers it. It says nothing when something was.</param>
internal readonly record struct StoreCopy(nint Reference, int Status);

/// <summary>
/// The calls the system's configuration is read by, each behind this so that a test can answer in place of it.
/// A reference is a number that stands for an object of the system's library.
/// </summary>
internal interface IDynamicStoreCalls
{
    /// <summary>The entry for IPv4 as a whole, which names the primary service.</summary>
    StoreCopy CopyGlobal();

    /// <summary>One entry of a service. The service is the text the entry for IPv4 as a whole names it by, borrowed from that entry.</summary>
    StoreCopy CopyOfService(nint service, StoreEntity entity);

    bool IsDictionary(nint reference);

    /// <summary>One value of an entry, or zero when the entry does not hold it. It is borrowed, and is not released.</summary>
    nint ValueOf(nint dictionary, StoreKey key);

    bool IsText(nint reference);

    /// <summary>How many characters a text has.</summary>
    nint TextLength(nint text);

    /// <summary>Copies the first characters of a text. The room given is never more than the text's length.</summary>
    void CopyText(nint text, Span<char> into);

    void Release(nint reference);
}

/// <summary>How reading one text out of an entry ended.</summary>
internal enum TextRead
{
    Read = 1,
    NotThere = 2,
    NotText = 3,
    TooLong = 4,
}

/// <summary>One entry of the primary service, for as long as it is held: what is read out of it is copied, within a bound.</summary>
internal readonly struct StoreEntry(IDynamicStoreCalls calls, nint reference)
{
    /// <summary>
    /// One text of the entry. Its kind is checked before it is treated as text, and its length before anything
    /// is made to hold it: one that is longer than is read is not read, and nothing of it is copied.
    /// </summary>
    public TextRead Text(StoreKey key, out string text)
    {
        text = string.Empty;
        var value = calls.ValueOf(reference, key);
        if (value == 0)
        {
            return TextRead.NotThere;
        }

        if (!calls.IsText(value))
        {
            return TextRead.NotText;
        }

        var length = calls.TextLength(value);
        if (length < 0 || length > PrimaryService.MostTextCharacters)
        {
            return TextRead.TooLong;
        }

        Span<char> characters = stackalloc char[(int)length];
        calls.CopyText(value, characters);
        text = new string(characters);
        return TextRead.Read;
    }
}

/// <summary>
/// Reads one entry of this Mac's primary service for IPv4 out of the system's configuration: it asks which
/// service that is, and then for that service's entry. It asks this Mac's own configuration and nothing else,
/// and what it is handed is input: its kind is checked, what is read of it is bounded, and it is released on
/// every path.
/// </summary>
/// <remarks>
/// Verified on macOS 27.0.1, as a standard account in a login session: the entry for IPv4 as a whole is handed
/// over, a dictionary, and names the primary service as text; that service's entries for IPv4 and for DHCP are
/// handed over, each a dictionary; and an entry nobody has is nothing handed over with the status "no such key".
/// </remarks>
internal sealed class PrimaryService(IDynamicStoreCalls calls)
{
    /// <summary>kSCStatusNoKey: there is nothing under that key.</summary>
    internal const int NoSuchKey = 1004;

    /// <summary>kSCStatusAccessError.</summary>
    internal const int AccessRefused = 1003;

    /// <summary>The longest text that is read. An address, a hardware address, and an interface's name are far shorter.</summary>
    internal const int MostTextCharacters = 64;

    private long _outstanding;

    /// <summary>
    /// How many references into the system's library are held now. Each one taken is released on every path, so
    /// between two readings it is zero, and a test holds it to that.
    /// </summary>
    internal long Outstanding => Interlocked.Read(ref _outstanding);

    /// <summary>Reads one entry of the primary service.</summary>
    /// <param name="whenThereIsNone">What it comes to when the system's configuration says there is no such entry: no primary service, or none of that kind for it.</param>
    /// <param name="read">Reads the entry while it is held. It is handed a dictionary.</param>
    public Observed<T> Read<T>(StoreEntity entity, T whenThereIsNone, Func<StoreEntry, Observed<T>> read)
        where T : class
    {
        var global = Taken(calls.CopyGlobal());
        if (global.Reference == 0)
        {
            return NothingHandedOver(global.Status, whenThereIsNone);
        }

        // SECURITY INVARIANT: whatever is handed over is this method's to release, and it is released on every
        // path below, a refusal and a failure among them. What is read of it is copied into plain values, each
        // within its bound, before it is let go; nothing of the system's library is kept.
        try
        {
            if (!calls.IsDictionary(global.Reference))
            {
                return Observed<T>.Not(RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as its entry for IPv4 is not a dictionary.");
            }

            // The service's name is borrowed from the entry: it is used while the entry is held, and never released.
            var service = calls.ValueOf(global.Reference, StoreKey.PrimaryService);
            if (service == 0)
            {
                return Observed<T>.Of(whenThereIsNone);
            }

            if (!calls.IsText(service))
            {
                return Observed<T>.Not(RouteNotToldReason.NotUnderstood, "What the system's configuration names as the primary service is not text.");
            }

            var entry = Taken(calls.CopyOfService(service, entity));
            if (entry.Reference == 0)
            {
                return NothingHandedOver(entry.Status, whenThereIsNone);
            }

            try
            {
                return calls.IsDictionary(entry.Reference)
                    ? read(new StoreEntry(calls, entry.Reference))
                    : Observed<T>.Not(RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as an entry of the primary service is not a dictionary.");
            }
            finally
            {
                Release(entry.Reference);
            }
        }
        finally
        {
            Release(global.Reference);
        }
    }

    // SECURITY INVARIANT: only "there is no such entry", said for the very call that handed nothing over, is
    // taken for none. Whatever else that call failed with is an entry that could not be read, and nothing is in
    // order by it.
    private static Observed<T> NothingHandedOver<T>(int status, T whenThereIsNone)
        where T : class => status switch
        {
            NoSuchKey => Observed<T>.Of(whenThereIsNone),
            AccessRefused => Observed<T>.Not(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."),
            _ => Observed<T>.Not(RouteNotToldReason.Failed, string.Create(CultureInfo.InvariantCulture, $"The system's configuration handed nothing over (status {status}).")),
        };

    private StoreCopy Taken(StoreCopy copy)
    {
        if (copy.Reference != 0)
        {
            Interlocked.Increment(ref _outstanding);
        }

        return copy;
    }

    private void Release(nint reference)
    {
        calls.Release(reference);
        Interlocked.Decrement(ref _outstanding);
    }
}

/// <summary>The real calls: SystemConfiguration's dynamic store by its public call, and CoreFoundation for what it hands over.</summary>
/// <remarks>
/// <para>
/// Signatures verified against the headers of the macOS SDK (MacOSX.sdk 27.0 of Xcode), compiled for arm64 and
/// for x86_64 with a static assertion for each width and constant used here: SystemConfiguration's
/// SCDynamicStore.h and SCDynamicStoreKey.h, and CoreFoundation's CFString.h, CFDictionary.h, and CFBase.h.
/// CFIndex and CFTypeID are 64 bits, CFStringEncoding is 32 bits, a UniChar is 16 bits, CFRange is two CFIndex
/// passed by value, and kCFStringEncodingUTF8 is 0x08000100.
/// </para>
/// <para>
/// The names are written out here and made into the library's text, and not taken from its data symbols. On
/// macOS 27.0.1 the public schema's own names hold exactly these: "State:", "IPv4", "DHCP", "PrimaryService",
/// and "InterfaceName". The two names of what the system resolved for the router, "ARPResolvedHardwareAddress"
/// and "ARPResolvedIPAddress", are in no header of the SDK: Apple's published source of the system's
/// configuration declares them in its private schema, each as text, and Apple's published source of the
/// program that configures a link sets both together in the service's entry for IPv4, once it has resolved the
/// router and for a link that is not point to point: the hardware address as pairs of small hexadecimal digits
/// with colons, and the address as four numbers with points. They are no interface Apple promises, which is why
/// a version nobody checked counts for nothing here, and why a value that is not there is only that.
/// </para>
/// </remarks>
internal sealed partial class MacDynamicStore : IDynamicStoreCalls
{
    /// <summary>kCFStringEncodingUTF8.</summary>
    private const uint Utf8 = 0x0800_0100;

    private static readonly Lazy<(nuint Dictionary, nuint Text)> Kinds = new(() => (CFDictionaryGetTypeID(), CFStringGetTypeID()));

    public StoreCopy CopyGlobal()
    {
        nint state = 0, entity = 0, key = 0;
        try
        {
            state = Text("State:");
            entity = Text("IPv4");
            key = Made(SCDynamicStoreKeyCreateNetworkGlobalEntity(0, state, entity));
            return Copy(key);
        }
        finally
        {
            ReleaseEach(state, entity, key);
        }
    }

    public StoreCopy CopyOfService(nint service, StoreEntity entity)
    {
        nint state = 0, name = 0, key = 0;
        try
        {
            state = Text("State:");
            name = Text(entity switch
            {
                StoreEntity.IPv4 => "IPv4",
                StoreEntity.Dhcp => "DHCP",
                _ => throw new ArgumentOutOfRangeException(nameof(entity), entity, "This is no entry that is read."),
            });
            key = Made(SCDynamicStoreKeyCreateNetworkServiceEntity(0, state, service, name));
            return Copy(key);
        }
        finally
        {
            ReleaseEach(state, name, key);
        }
    }

    public bool IsDictionary(nint reference) => CFGetTypeID(reference) == Kinds.Value.Dictionary;

    public nint ValueOf(nint dictionary, StoreKey key)
    {
        var name = Text(key switch
        {
            StoreKey.PrimaryService => "PrimaryService",
            StoreKey.InterfaceName => "InterfaceName",
            StoreKey.ResolvedHardwareAddress => "ARPResolvedHardwareAddress",
            StoreKey.ResolvedAddress => "ARPResolvedIPAddress",
            _ => throw new ArgumentOutOfRangeException(nameof(key), key, "This is no value that is read."),
        });
        try
        {
            return CFDictionaryGetValue(dictionary, name);
        }
        finally
        {
            CFRelease(name);
        }
    }

    public bool IsText(nint reference) => CFGetTypeID(reference) == Kinds.Value.Text;

    public nint TextLength(nint text) => CFStringGetLength(text);

    public void CopyText(nint text, Span<char> into) => CFStringGetCharacters(text, new CFRange(0, into.Length), MemoryMarshal.Cast<char, ushort>(into));

    public void Release(nint reference) => CFRelease(reference);

    // SECURITY INVARIANT: why nothing was handed over is a status the library keeps for each thread, and it is
    // whatever the last call that failed left there. So it is asked only here: on the same thread, straight
    // after the one call that handed nothing over, before anything else is called. It is never asked after a
    // call that handed something over, and never for a call that was not made.
    private static StoreCopy Copy(nint key)
    {
        // Asked with no store, the library uses a session of its own.
        var value = SCDynamicStoreCopyValue(0, key);
        return value == 0 ? new StoreCopy(0, SCError()) : new StoreCopy(value, 0);
    }

    private static nint Text(string text) => Made(CFStringCreateWithCString(0, text, Utf8));

    // The library making no text or no key out of a name written here is a defect, and never "there is none".
    private static nint Made(nint reference) =>
        reference != 0 ? reference : throw new InvalidOperationException("The system's library made nothing out of a name.");

    private static void ReleaseEach(params ReadOnlySpan<nint> references)
    {
        foreach (var reference in references)
        {
            if (reference != 0)
            {
                CFRelease(reference);
            }
        }
    }

    /// <summary>CFRange: where a stretch begins and how long it is, two CFIndex passed by value.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct CFRange(nint location, nint length)
    {
        public readonly nint Location = location;
        public readonly nint Length = length;
    }

    // CFPropertyListRef SCDynamicStoreCopyValue(SCDynamicStoreRef store, CFStringRef key). The caller releases
    // what it returns.
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial nint SCDynamicStoreCopyValue(nint store, nint key);

    // CFStringRef SCDynamicStoreKeyCreateNetworkGlobalEntity(CFAllocatorRef, CFStringRef domain, CFStringRef entity).
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial nint SCDynamicStoreKeyCreateNetworkGlobalEntity(nint allocator, nint domain, nint entity);

    // CFStringRef SCDynamicStoreKeyCreateNetworkServiceEntity(CFAllocatorRef, CFStringRef domain, CFStringRef serviceID, CFStringRef entity).
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial nint SCDynamicStoreKeyCreateNetworkServiceEntity(nint allocator, nint domain, nint service, nint entity);

    // int SCError(void).
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial int SCError();

    // CFStringRef CFStringCreateWithCString(CFAllocatorRef, const char *cStr, CFStringEncoding encoding). The
    // caller releases what it returns.
    [LibraryImport(MacLibraries.CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint CFStringCreateWithCString(nint allocator, string text, uint encoding);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFRelease(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFGetTypeID(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFStringGetTypeID();

    // const void *CFDictionaryGetValue(CFDictionaryRef, const void *key). What it returns must not be released.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDictionaryGetValue(nint dictionary, nint key);

    // CFIndex CFStringGetLength(CFStringRef): how many 16-bit units the text has.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFStringGetLength(nint text);

    // void CFStringGetCharacters(CFStringRef, CFRange, UniChar *buffer). The range must lie within the text.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFStringGetCharacters(nint text, CFRange range, Span<ushort> buffer);
}
