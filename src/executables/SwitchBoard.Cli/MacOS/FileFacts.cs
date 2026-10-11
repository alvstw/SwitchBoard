using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli.MacOS;

/// <summary>
/// What the system says of a file that was opened: what it is, whose it is, who may write it, how many names
/// it has, and how large it is. The base class library does not say whose a file is.
/// </summary>
/// <remarks>
/// A file is opened once, asked about through what was opened, and read through the same. Whatever is at the
/// path afterwards, or was a moment before, what is checked is what is read.
/// </remarks>
/// <param name="Exists">Whether there is anything at the path.</param>
/// <param name="IsLink">The path's last part is a link, and links are not followed.</param>
/// <param name="IsRegularFile">A file, and not a directory or anything else.</param>
/// <param name="Owner">The number of the account that owns it.</param>
/// <param name="OthersMayWrite">Whether its group or everyone may write it.</param>
/// <param name="Links">How many names it has. More than one means it is also somewhere else.</param>
/// <param name="Size">Its length in bytes.</param>
internal readonly partial record struct FileFacts(bool Exists, bool IsLink, bool IsRegularFile, uint Owner, bool OthersMayWrite, int Links, long Size)
{
    // What the system answers about a file, and where each thing is in it. The same on both kinds of Mac.
    private const int AnswerBytes = 144;
    private const int ModeAt = 4;
    private const int LinksAt = 6;
    private const int OwnerAt = 16;
    private const int SizeAt = 96;
    private const ushort KindMask = 0xF000;
    private const ushort RegularFile = 0x8000;
    private const ushort GroupOrOthersWrite = 0x12;

    // Read only, never waiting on what is opened, never through a link in the last part, and not passed on
    // to anything this program might start.
    private const int NeverWaiting = 0x4;
    private const int NoLinkFollowed = 0x100;
    private const int NotPassedOn = 0x1000000;

    private const int NoSuchEntry = 2;
    private const int LinkMet = 62;

    /// <summary>The account this program runs as.</summary>
    public static uint CurrentAccount => Native.EffectiveAccount();

    /// <summary>
    /// Opens what is at a path, says what was opened, and reads it when it is a file no larger than
    /// <paramref name="most"/>.
    /// </summary>
    /// <param name="path">Where to look.</param>
    /// <param name="most">The largest file that is read.</param>
    /// <param name="throughLinks">Whether a link at the path is followed. Only for what is safe to read from anywhere.</param>
    /// <param name="content">What the file holds. Empty when it was not read.</param>
    public static FileFacts Read(string path, int most, bool throughLinks, out byte[] content)
    {
        content = [];
        var descriptor = Native.Open(path, NeverWaiting | NotPassedOn | (throughLinks ? 0 : NoLinkFollowed));
        if (descriptor < 0)
        {
            return Marshal.GetLastPInvokeError() switch
            {
                LinkMet => new FileFacts(Exists: true, IsLink: true, false, 0, false, 0, 0),
                NoSuchEntry => default,
                var error => throw new IOException($"'{path}' could not be opened (error {error})."),
            };
        }

        using var opened = new SafeFileHandle(descriptor, ownsHandle: true);
        Span<byte> answer = stackalloc byte[AnswerBytes];

        // On an Intel Mac the plain name is an older call with another layout; the one with this layout has a
        // name of its own there.
        var failed = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? Native.StatusOnIntel(descriptor, answer)
            : Native.Status(descriptor, answer);
        if (failed != 0)
        {
            throw new IOException($"'{path}' could not be asked about (error {Marshal.GetLastPInvokeError()}).");
        }

        var mode = BitConverter.ToUInt16(answer[ModeAt..]);
        var facts = new FileFacts(
            Exists: true,
            IsLink: false,
            IsRegularFile: (mode & KindMask) == RegularFile,
            Owner: BitConverter.ToUInt32(answer[OwnerAt..]),
            OthersMayWrite: (mode & GroupOrOthersWrite) != 0,
            Links: BitConverter.ToUInt16(answer[LinksAt..]),
            Size: BitConverter.ToInt64(answer[SizeAt..]));

        if (facts.IsRegularFile && facts.Size <= most)
        {
            var bytes = new byte[facts.Size];
            var read = 0;
            while (read < bytes.Length && RandomAccess.Read(opened, bytes.AsSpan(read), read) is > 0 and var more)
            {
                read += more;
            }

            content = bytes[..read];
        }

        return facts;
    }

    private static partial class Native
    {
        // Never given the flag that creates a file, so the third argument the system would then read is never needed.
        [LibraryImport(SystemLibrary.Path, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        public static partial int Open(string path, int flags);

        [LibraryImport(SystemLibrary.Path, EntryPoint = "fstat", SetLastError = true)]
        public static partial int Status(int descriptor, Span<byte> answer);

        [LibraryImport(SystemLibrary.Path, EntryPoint = "fstat$INODE64", SetLastError = true)]
        public static partial int StatusOnIntel(int descriptor, Span<byte> answer);

        [LibraryImport(SystemLibrary.Path, EntryPoint = "geteuid")]
        public static partial uint EffectiveAccount();
    }
}
