using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;

namespace SwitchBoard.Cli;

internal static class ConfigInput
{
    internal static Result<string> Read(string file) =>
        SafeTextFile.Read(file, "Configuration", 4 * 1024 * 1024);
}

internal static partial class SafeTextFile
{
    private const int NonBlocking = 0x4, CloseOnExec = 0x01000000, NoFollowAnywhere = 0x20000000;
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    // SECURITY INVARIANT: open without following links, then inspect and read the same
    // regular file descriptor. A growing input must neither bypass the cap nor be truncated.
    internal static Result<string> Read(string file, string label, int maxBytes)
    {
        var path = Path.GetFullPath(file);
        if (path.StartsWith("/tmp/", StringComparison.Ordinal) || path.StartsWith("/var/", StringComparison.Ordinal))
            path = "/private" + path;

        using var handle = new SafeFileHandle(Open(path, NonBlocking | CloseOnExec | NoFollowAnywhere), ownsHandle: true);
        if (handle.IsInvalid)
        {
            var name = char.ToLowerInvariant(label[0]) + label[1..];
            return new InvalidValueError($"Cannot open {name} file. Use a readable file without symlinks.");
        }

        var result = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? StatusIntel(handle, out var stat) : Status(handle, out stat);
        if (result != 0 || (stat.Mode & 0xf000) != 0x8000)
            return new InvalidValueError($"{label} input must be a regular file.");
        if (stat.Size < 0 || stat.Size > maxBytes)
        {
            var limit = maxBytes >= 1024 * 1024 ? $"{maxBytes / (1024 * 1024)} MiB" : $"{maxBytes / 1024} KiB";
            return new InvalidValueError($"{label} file exceeds {limit}.");
        }

        var bytes = new byte[stat.Size + 1];
        var count = 0;
        while (count < bytes.Length && RandomAccess.Read(handle, bytes.AsSpan(count), count) is > 0 and var read)
            count += read;
        if (count != stat.Size) return new InvalidValueError($"{label} file changed size while reading.");
        try
        {
            var data = bytes.AsSpan(0, count);
            if (data.StartsWith(Encoding.UTF8.Preamble)) data = data[Encoding.UTF8.Preamble.Length..];
            return new UTF8Encoding(false, true).GetString(data);
        }
        catch (DecoderFallbackException)
        {
            return new InvalidValueError($"{label} file must contain UTF-8 text.");
        }
    }

    // Darwin sys/stat.h, 64-bit inode layout on both supported architectures.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct FileStatus
    {
        [FieldOffset(4)] internal ushort Mode;
        [FieldOffset(96)] internal long Size;
    }

    [LibraryImport(LibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "fstat")]
    private static partial int Status(SafeFileHandle file, out FileStatus status);

    [LibraryImport(LibSystem, EntryPoint = "fstat$INODE64")]
    private static partial int StatusIntel(SafeFileHandle file, out FileStatus status);
}
