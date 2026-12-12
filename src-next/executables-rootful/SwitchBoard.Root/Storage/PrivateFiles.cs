using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.Storage;

internal static class PrivateFiles
{
    public static bool IsDigest(string? text) => text is { Length: 64 } && text.All(char.IsAsciiHexDigitLower);
    public static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Missing and corrupt state are distinct. Never bootstrap over a malformed commitment.
    public static T? Read<T>(this RootFilesystem files, string path, JsonTypeInfo<T> type) where T : class =>
        ReadCore(files, path, type, allowGroupReadable: false);

    // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
    // Non-secret update metadata files are written 0640 root:_switchboard by Installer (or 0600 root:wheel); neither permits non-root writes.
    public static T? ReadGroupReadable<T>(this RootFilesystem files, string path, JsonTypeInfo<T> type) where T : class =>
        ReadCore(files, path, type, allowGroupReadable: true);

    private static T? ReadCore<T>(RootFilesystem files, string path, JsonTypeInfo<T> type, bool allowGroupReadable) where T : class
    {
        if (!files.Exists(path))
        {
            return null;
        }

        var validMode = files.VerifyRegularFile(path) ||
            (allowGroupReadable && files.VerifyRegularFile(path, RootFilesystem.GroupReadableFileMode, files.StateDirectoryGroup));
        if (!validMode)
        {
            throw new InvalidDataException("Invalid private file mode.");
        }

        return JsonSerializer.Deserialize(files.ReadFileBounded(path, 64 * 1024), type)
            ?? throw new InvalidDataException("Empty private record.");
    }

    public static void Write<T>(this RootFilesystem files, string path, T record, JsonTypeInfo<T> type) where T : class
    {
        var directory = Path.GetDirectoryName(path)!;
        if (directory.EndsWith("/state", StringComparison.Ordinal))
        {
            files.EnsureStateDirectory(directory);
        }
        else
        {
            files.EnsureDirectory(directory);
        }

        files.PlaceFileAtomically(path, JsonSerializer.SerializeToUtf8Bytes(record, type));
        if (!Equals(record, files.Read(path, type)))
        {
            throw new InvalidDataException("Private record readback failed.");
        }
    }

    public static bool IsStorageFailure(Exception ex) =>
        ex is IOException or InvalidDataException or JsonException or UnauthorizedAccessException or ArgumentException;
}
