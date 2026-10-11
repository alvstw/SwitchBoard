namespace SwitchBoard.Transport;

/// <summary>The one system library the code here calls on a Mac, by its full path.</summary>
// SECURITY INVARIANT: a native library is named by its full path, always. One named by its file name alone is
// searched for, and on a Mac the search includes the directory the program was started in: whoever can put a
// file there would have their code run as whoever started the program, root included. NativeImportTests holds
// every import in the repository to this.
public static class SystemLibrary
{
    /// <summary>The Mac's own C library and everything beneath it.</summary>
    public const string Path = "/usr/lib/libSystem.B.dylib";
}
