using System.Runtime.InteropServices;
using SwitchBoard.Kernel;

namespace SwitchBoard.Platform.Persistence;

internal static partial class PlatformStorePermissions
{
    private const string SystemLibrary = "/usr/lib/libSystem.B.dylib";
    private const UnixFileMode FileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode DirectoryMode = FileMode | UnixFileMode.UserExecute;

    // Darwin's 64-bit inode layout. Inspect the link itself, without opening a second
    // descriptor whose close could release another SQLite connection's process locks.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct Status
    {
        [FieldOffset(4)] internal ushort Mode;
        [FieldOffset(6)] internal ushort Links;
        [FieldOffset(16)] internal uint Owner;
    }

    [LibraryImport(SystemLibrary, EntryPoint = "lstat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LinkStatusArm(string path, out Status status);

    [LibraryImport(SystemLibrary, EntryPoint = "lstat$INODE64", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int LinkStatusIntel(string path, out Status status);

    [LibraryImport(SystemLibrary, EntryPoint = "geteuid")]
    private static partial uint EffectiveUser();

    [LibraryImport(SystemLibrary, EntryPoint = "chmod", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Chmod(string path, ushort mode);

    private static int Inspect(string path, out Status status) =>
        RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? LinkStatusIntel(path, out status)
            : LinkStatusArm(path, out status);

    // SECURITY INVARIANT: INV-STORE-PERMISSIONS
    // Composition supplies a dedicated directory. Secure it before SQLite can create
    // the database or a journal, and secure the database before the first statement.
    internal static void Prepare(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || Path.GetFullPath(path) != path ||
            Path.EndsInDirectorySeparator(path) || Path.GetDirectoryName(path) is not { } parent || parent == "/")
        {
            throw Refused();
        }

        Directory.CreateDirectory(parent, DirectoryMode);
        Enforce(parent, DirectoryMode);
        Enforce(path, FileMode, allowMissing: true);
    }

    internal static void SecureDatabase(string path) => Enforce(path, FileMode);

    private static void Enforce(string path, UnixFileMode mode, bool allowMissing = false)
    {
        if (Inspect(path, out var status) != 0)
        {
            if (allowMissing && Marshal.GetLastPInvokeError() == 2) // ENOENT
            {
                return;
            }

            throw Refused();
        }

        var type = status.Mode & 0xf000;
        if (status.Owner != EffectiveUser() ||
            (mode == DirectoryMode ? type != 0x4000 : type != 0x8000 || status.Links != 1))
        {
            throw Refused();
        }

        if ((status.Mode & 0xfff) != (int)mode &&
            (Chmod(path, (ushort)mode) != 0 || Inspect(path, out status) != 0 || (status.Mode & 0xfff) != (int)mode))
        {
            throw Refused();
        }
    }

    private static StoreException Refused() => new(new SecurityViolationError("The store path could not be secured."));
}
