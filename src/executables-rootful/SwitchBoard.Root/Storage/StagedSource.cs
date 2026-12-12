using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

internal static partial class StagedSource
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct Status
    {
        [FieldOffset(4)] public ushort Mode;
        [FieldOffset(6)] public ushort Links;
        [FieldOffset(16)] public uint Owner;
        [FieldOffset(96)] public long Size;
    }

    [LibraryImport(LibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "fstat")]
    private static partial int StatArm(int fd, out Status status);

    [LibraryImport(LibSystem, EntryPoint = "fstat$INODE64")]
    private static partial int StatIntel(int fd, out Status status);

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS
    // Staging is service-owned. RootFilesystem deliberately refuses such files on a live Mac.
    // Inspect and consume a single nonblocking descriptor, refusing links in every component.
    public static byte[] Read(RootLayout layout, RootFilesystem files, string path, int limit, uint? serviceUid)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) || path.Any(char.IsControl))
        {
            throw new IOException("Invalid staged file path.");
        }

        if (layout.IsSandbox && files.IsSandbox && path.StartsWith(layout.RootPrefix + "/", StringComparison.Ordinal))
        {
            return files.ReadFileBounded(path, limit);
        }

        if (layout.IsSandbox || serviceUid is null or 0 || Path.GetDirectoryName(path) != layout.StagingDir)
        {
            throw new IOException("Staged file is outside the service staging directory.");
        }

        const int noFollowAnywhere = 0x20000000, closeOnExec = 0x01000000, nonBlocking = 4;
        var fd = Open(path, noFollowAnywhere | closeOnExec | nonBlocking);
        if (fd < 0)
        {
            throw new IOException("Cannot open staged material.");
        }

        using var file = new SafeFileHandle(fd, true);
        var result = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? StatIntel(fd, out var status) : StatArm(fd, out status);
        if (result != 0 || status.Owner != serviceUid || status.Links != 1 || (status.Mode & 0xf000) != 0x8000 ||
            status.Size <= 0 || status.Size > limit)
        {
            throw new IOException("Untrusted staged file.");
        }

        using var stream = new FileStream(file, FileAccess.Read);
        var bytes = new byte[status.Size];
        stream.ReadExactly(bytes);
        return stream.ReadByte() == -1 ? bytes : throw new IOException("Staged file grew during transfer.");
    }
}
