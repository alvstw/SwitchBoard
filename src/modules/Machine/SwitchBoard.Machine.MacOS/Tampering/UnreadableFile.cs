using System.Runtime.InteropServices;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.MacOS.Files;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal static partial class UnreadableFile
{
    // sys/fcntl.h and sys/stat.h, using the same 64-bit inode layout as BoundedFile.
    private const int CurrentDirectory = -2;
    private const int NoLinkAnywhere = 0x0800;

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Only a refused sudoers.d file can take this path. Check the kind again with AT_SYMLINK_NOFOLLOW_ANY.
    // No access time or padding enters the fingerprint. A marker distinguishes this from an empty file.
    public static Result<Fingerprint> Metadata(string path)
    {
        Span<byte> status = stackalloc byte[BoundedFile.AnswerBytes];
        var result = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? StatusOnIntel(CurrentDirectory, path, status, NoLinkAnywhere)
            : Status(CurrentDirectory, path, status, NoLinkAnywhere);
        if (result != 0 || (BitConverter.ToUInt16(status[BoundedFile.ModeAt..]) & BoundedFile.KindMask) != BoundedFile.RegularFile)
        {
            return new SourceReadError(ReadFault.Refused, "Metadata for a refused file could not be read safely.");
        }

        using var bytes = new MemoryStream();
        bytes.Write("unreadable"u8);
        bytes.Write(status[4..24]); // mode, links, inode, uid, gid
        bytes.Write(status[48..80]); // modification and status change times
        bytes.Write(status.Slice(BoundedFile.SizeAt, sizeof(long)));
        return Fingerprint.Of(bytes.ToArray());
    }

    [LibraryImport(MacLibraries.System, EntryPoint = "fstatat", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Status(int directory, string path, Span<byte> status, int flags);

    [LibraryImport(MacLibraries.System, EntryPoint = "fstatat$INODE64", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatusOnIntel(int directory, string path, Span<byte> status, int flags);
}
