namespace SwitchBoard.Network.MacOS;

/// <summary>The system libraries this adapter calls, each by its full path.</summary>
// SECURITY INVARIANT: a native library is named by its full path, always. One named by its file name alone is
// searched for, and on a Mac the search includes the directory the program was started in: whoever can put a
// file there would have their code run as whoever started the program. NativeImportTests holds every import in
// the repository to this.
internal static class MacLibraries
{
    /// <summary>The Mac's own C library and everything beneath it.</summary>
    public const string System = "/usr/lib/libSystem.B.dylib";

    /// <summary>The library whose objects the system's configuration hands over.</summary>
    public const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

    /// <summary>The library that answers for the system's configuration, the lease of a link among it.</summary>
    public const string SystemConfiguration = "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration";
}
