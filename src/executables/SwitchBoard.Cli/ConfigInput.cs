using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;
using static SwitchBoard.Cli.CliDarwinNative;

namespace SwitchBoard.Cli;

internal static class ConfigInput
{
    internal static Result<string> Read(string file) =>
        SafeTextFile.Read(file, "Configuration", 4 * 1024 * 1024);
}

internal static class SafeTextFile
{
    // SECURITY INVARIANT: open without following links, then inspect and read the same
    // regular file descriptor. A growing input must neither bypass the cap nor be truncated.
    internal static Result<string> Read(string file, string label, int maxBytes)
    {
        var path = ExpandKnownAlias(Path.GetFullPath(file));
        using var handle = new SafeFileHandle(Open(path, OpenNonBlocking | OpenCloseOnExec | OpenNoFollowAnywhere), ownsHandle: true);
        if (handle.IsInvalid)
        {
            var name = char.ToLowerInvariant(label[0]) + label[1..];
            return new InvalidValueError($"Cannot open {name} file. Use a readable file without symlinks.");
        }

        if (Fstat(handle, out var stat) != 0 || (stat.Mode & KindMask) != RegularKind)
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
}
