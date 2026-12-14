using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.MacOS.Files;

/// <summary>
/// Reads a file of this Mac's as input: a regular file, reached through no link, and no larger than a limit.
/// It is opened once, asked about through what was opened, and read through the same, so what is checked is
/// what is read, whatever is at the path a moment later.
/// </summary>
/// <remarks>
/// Layouts and flags are those of sys/fcntl.h and sys/stat.h of the macOS SDK: struct stat is 144 bytes with
/// st_mode at 4 and st_size at 96, and on an Intel Mac the call with that layout has a name of its own. The
/// adapter's tests hold each of them to the SDK's headers, for arm64 and for x86_64, on a Mac that has an SDK.
/// </remarks>
internal static partial class BoundedFile
{
    // What the system answers about a file, and where each thing is in it. The same on both kinds of Mac.
    internal const int AnswerBytes = 144;
    internal const int ModeAt = 4;
    internal const int SizeAt = 96;
    internal const ushort KindMask = 0xF000;
    internal const ushort RegularFile = 0x8000;
    internal const ushort Folder = 0x4000;

    // O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY: read only, never waiting on what is opened, not passed
    // on to anything, and through no link anywhere in the path, not only in its last part.
    internal const int ReadOnly = 0x0;
    internal const int NeverWaiting = 0x4;
    internal const int NotPassedOn = 0x1000000;
    internal const int NoLinkAnywhere = 0x20000000;

    /// <summary>What a file holds, when it is a regular file of at most <paramref name="most"/> bytes that no link leads to.</summary>
    // SECURITY INVARIANT: what this Mac keeps in a file is input. It is read with a size limit, never through a
    // link, and only when it is a regular file. A path is written out in full where it is used, with the real
    // names of its directories, and is never made from anything that was read.
    public static Result<byte[]> Read(string path, int most)
    {
        var descriptor = Open(path, ReadOnly | NeverWaiting | NotPassedOn | NoLinkAnywhere);
        if (descriptor < 0)
        {
            return NotOpened(Marshal.GetLastPInvokeError());
        }

        using var opened = new SafeFileHandle(descriptor, ownsHandle: true);
        Span<byte> answer = stackalloc byte[AnswerBytes];
        if (!AskedAbout(descriptor, answer))
        {
            return new SourceReadError(ReadFault.CallFailed, $"It could not be asked about (error {Marshal.GetLastPInvokeError()}).");
        }

        if ((BitConverter.ToUInt16(answer[ModeAt..]) & KindMask) != RegularFile)
        {
            return new SourceReadError(ReadFault.NotAFile, "It is not a regular file.");
        }

        var size = BitConverter.ToInt64(answer[SizeAt..]);
        if (size < 0 || size > most)
        {
            return new SourceReadError(ReadFault.TooLarge, $"It is larger than the {most} bytes that are read.");
        }

        // One byte more than its size is asked for, so that a file that grew after it was asked about is found
        // out and not cut short: a cut file would be read as whatever its first part happens to say.
        var bytes = new byte[size + 1];
        var read = 0;
        try
        {
            while (read < bytes.Length && RandomAccess.Read(opened, bytes.AsSpan(read), read) is > 0 and var more)
            {
                read += more;
            }
        }
        catch (Exception unreadable) when (unreadable is IOException or UnauthorizedAccessException)
        {
            return new SourceReadError(ReadFault.CallFailed, "It was opened and could not be read.");
        }

        return read == size
            ? bytes[..read]
            : new SourceReadError(ReadFault.CallFailed, "Its size changed while it was being read. It is read again the next time.");
    }

    /// <summary>
    /// Whether a folder is there: a real directory, reached through no link. It is opened the way a file is and
    /// asked about through what was opened, and nothing in it is read or listed.
    /// </summary>
    // SECURITY INVARIANT: that a file is not there says something only where the folder it would be in is. A
    // folder is held to the same rule as a file: never through a link, and only when it is what it should be.
    public static UnitResult IsAFolder(string path)
    {
        var descriptor = Open(path, ReadOnly | NeverWaiting | NotPassedOn | NoLinkAnywhere);
        if (descriptor < 0)
        {
            return NotOpened(Marshal.GetLastPInvokeError());
        }

        using var opened = new SafeFileHandle(descriptor, ownsHandle: true);
        Span<byte> answer = stackalloc byte[AnswerBytes];
        if (!AskedAbout(descriptor, answer))
        {
            return new SourceReadError(ReadFault.CallFailed, $"It could not be asked about (error {Marshal.GetLastPInvokeError()}).");
        }

        return (BitConverter.ToUInt16(answer[ModeAt..]) & KindMask) == Folder
            ? UnitResult.Success()
            : new SourceReadError(ReadFault.NotAFolder, "It is not a folder.");
    }

    /// <summary>
    /// Reads the raw target bytes of a symbolic link without opening, following, or lossily decoding its target.
    /// </summary>
    public static Result<byte[]> ReadLinkTargetBytes(string path)
    {
        Span<byte> buffer = stackalloc byte[1024];
        var length = ReadLink(path, buffer, (nuint)buffer.Length);
        if (length < 0)
        {
            return NotOpened(Marshal.GetLastPInvokeError());
        }

        if (length == 0 || length >= buffer.Length)
        {
            return new SourceReadError(ReadFault.TooLarge, "The symbolic link target exceeds 1023 bytes.");
        }

        return buffer[..(int)length].ToArray();
    }

    private static SourceReadError NotOpened(int error) => error switch
    {
        MacSystem.NoSuchEntry or MacSystem.NotADirectory => new SourceReadError(ReadFault.NotThere, "It is not there."),
        MacSystem.AccessDenied or MacSystem.NotPermitted => new SourceReadError(ReadFault.Refused, "macOS refused to open it for the account that read it."),
        MacSystem.LinkMet => new SourceReadError(ReadFault.Link, "It is a link, or is reached through one, and links are not followed."),
        _ => new SourceReadError(ReadFault.CallFailed, $"It could not be opened (error {error})."),
    };

    private static bool AskedAbout(int descriptor, Span<byte> answer) =>
        (RuntimeInformation.ProcessArchitecture == Architecture.X64 ? StatusOnIntel(descriptor, answer) : Status(descriptor, answer)) == 0;

    // Never given the flag that creates a file, so the third argument the system would then read is never needed.
    [LibraryImport(MacLibraries.System, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(MacLibraries.System, EntryPoint = "fstat", SetLastError = true)]
    private static partial int Status(int descriptor, Span<byte> answer);

    [LibraryImport(MacLibraries.System, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int StatusOnIntel(int descriptor, Span<byte> answer);

    [LibraryImport(MacLibraries.System, EntryPoint = "readlink", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint ReadLink(string path, Span<byte> buffer, nuint size);
}
