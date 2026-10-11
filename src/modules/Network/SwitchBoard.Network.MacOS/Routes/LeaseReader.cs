using System.Globalization;
using System.Runtime.InteropServices;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// The calls the lease of the primary link is read by, each behind this so that a test can answer in place of
/// the system's configuration. A reference is a number that stands for an object of the system's library.
/// </summary>
internal interface ILeaseCalls
{
    /// <summary>
    /// The lease of the primary service, or zero. What it hands over is the caller's to release. Why it handed
    /// nothing over is not asked of it: that is a status the library keeps for each thread, and this call can
    /// hand nothing over without having set it.
    /// </summary>
    nint CopyLease();

    bool IsDictionary(nint reference);

    /// <summary>One option of a lease, or zero when the lease does not carry it. It is borrowed, and is not released.</summary>
    nint OptionData(nint lease, byte code);

    bool IsData(nint reference);

    nint DataLength(nint data);

    /// <summary>Copies the first bytes of a piece of data. The room given is never more than the data's length.</summary>
    void CopyBytes(nint data, Span<byte> into);

    void Release(nint reference);
}

/// <summary>
/// Reads what the lease of the primary link says of classless static routes, through SystemConfiguration's one
/// public call for the lease of the primary service. It asks this Mac's own configuration and nothing else.
/// </summary>
/// <remarks>
/// Verified on macOS 27.0.1, as a standard account in a login session: the call hands a lease over, a
/// dictionary, and an option it carries is data. macOS keeps with a lease only the options it asked the network
/// for; option 121 is among them and option 249 is not, so 249 is read and is not expected. A service that is
/// set by hand has no lease, and the call hands nothing over for it. Why it handed nothing over is not asked of
/// the status the library keeps for each thread. Apple's published source of the call hands nothing over on
/// several paths: on two of them the status is that of a question that was answered, and on one, where it
/// cannot make a key, it asks nothing at all, so the status is whatever an earlier call left there. Whether
/// there is no lease is asked of the system's configuration itself instead, for the entry a lease is kept in.
/// </remarks>
internal sealed class LeaseReader(ILeaseCalls calls, PrimaryService service)
{
    /// <summary>The longest option that is read. A DHCP message is far shorter than this.</summary>
    internal const int MostOptionBytes = 2048;

    private long _outstanding;

    /// <summary>
    /// How many references into the system's library this reader holds now. Each one taken is released on every
    /// path, so between two readings it is zero, and a test holds it to that.
    /// </summary>
    internal long Outstanding => Interlocked.Read(ref _outstanding);

    public Observed<Lease> Read()
    {
        var lease = calls.CopyLease();
        if (lease == 0)
        {
            // SECURITY INVARIANT: only "there is no lease" is taken for no lease, and never on the word of a
            // status an earlier call may have left behind. The system's configuration is asked for the very
            // entry a lease is kept in: that it has no primary service, or no such entry for it, said for that
            // very question, is no lease. An entry that is there when the call for the lease handed nothing
            // over is a lease that could not be read, and so is whatever else the question fails with: nothing
            // is in order by either.
            return service.Read(
                StoreEntity.Dhcp,
                Lease.None,
                static _ => NotRead(RouteNotToldReason.Failed, "The system's configuration holds a lease for the primary service, and the call that reads a lease handed none over."));
        }

        // SECURITY INVARIANT: the lease is this method's to release, and it is released on every path below, a
        // refusal and a failure among them. What it holds is copied into plain values, each within its bound,
        // before it is let go; nothing of the system's library is kept.
        Interlocked.Increment(ref _outstanding);
        try
        {
            if (!calls.IsDictionary(lease))
            {
                return NotRead(RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as the lease is not a dictionary.");
            }

            var options = new List<ClasslessRoutesOption>();
            foreach (var code in ClasslessRoutes.Options)
            {
                // An option is borrowed from the lease: it is read while the lease is held, and never released.
                var data = calls.OptionData(lease, code);
                if (data == 0)
                {
                    continue;
                }

                if (!calls.IsData(data))
                {
                    return NotRead(RouteNotToldReason.NotUnderstood, string.Create(CultureInfo.InvariantCulture, $"Option {code} of the lease is not data."));
                }

                // The length is checked before anything is made to hold that many bytes.
                var length = calls.DataLength(data);
                if (length < 0 || length > MostOptionBytes)
                {
                    return NotRead(RouteNotToldReason.TooMuch, string.Create(CultureInfo.InvariantCulture, $"Option {code} of the lease is longer than the {MostOptionBytes} bytes that are read."));
                }

                var bytes = new byte[length];
                calls.CopyBytes(data, bytes);
                options.Add(ClasslessRoutes.Parse(code, bytes));
            }

            return Observed<Lease>.Of(new Lease(Held: true, options));
        }
        finally
        {
            calls.Release(lease);
            Interlocked.Decrement(ref _outstanding);
        }
    }

    private static Observed<Lease> NotRead(RouteNotToldReason why, string because) => Observed<Lease>.Not(why, because);
}

/// <summary>The real calls: SystemConfiguration for the lease, and CoreFoundation for what it hands over.</summary>
/// <remarks>
/// Signatures verified against the headers of the macOS SDK (MacOSX.sdk 27.0 of Xcode), compiled for arm64 and
/// for x86_64 with a static assertion for each width and constant used here:
/// SystemConfiguration/SCDynamicStoreCopyDHCPInfo.h, SystemConfiguration/SystemConfiguration.h, CFBase.h,
/// CFData.h, CFDictionary.h. CFIndex and CFTypeID are 64 bits, UInt8 is one byte, and CFRange is two CFIndex
/// passed by value.
/// </remarks>
internal sealed partial class MacLease : ILeaseCalls
{
    private static readonly Lazy<(nuint Dictionary, nuint Data)> Kinds = new(() => (CFDictionaryGetTypeID(), CFDataGetTypeID()));

    // Asked with no store, the library uses a session of its own; asked with no service, it answers for the
    // primary one.
    public nint CopyLease() => SCDynamicStoreCopyDHCPInfo(0, 0);

    public bool IsDictionary(nint reference) => CFGetTypeID(reference) == Kinds.Value.Dictionary;

    public nint OptionData(nint lease, byte code) => DHCPInfoGetOptionData(lease, code);

    public bool IsData(nint reference) => CFGetTypeID(reference) == Kinds.Value.Data;

    public nint DataLength(nint data) => CFDataGetLength(data);

    public void CopyBytes(nint data, Span<byte> into) => CFDataGetBytes(data, new CFRange(0, into.Length), into);

    public void Release(nint reference) => CFRelease(reference);

    /// <summary>CFRange: where a stretch begins and how long it is, two CFIndex passed by value.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct CFRange(nint location, nint length)
    {
        public readonly nint Location = location;
        public readonly nint Length = length;
    }

    // CFDictionaryRef SCDynamicStoreCopyDHCPInfo(SCDynamicStoreRef store, CFStringRef serviceID). The caller
    // releases what it returns.
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial nint SCDynamicStoreCopyDHCPInfo(nint store, nint serviceId);

    // CFDataRef DHCPInfoGetOptionData(CFDictionaryRef info, UInt8 code). What it returns must not be released.
    [LibraryImport(MacLibraries.SystemConfiguration)]
    private static partial nint DHCPInfoGetOptionData(nint info, byte code);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFRelease(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFGetTypeID(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDataGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDataGetLength(nint data);

    // void CFDataGetBytes(CFDataRef, CFRange, UInt8 *buffer). The range must lie within the data.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFDataGetBytes(nint data, CFRange range, Span<byte> buffer);
}
