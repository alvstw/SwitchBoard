using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Darwin single-descriptor opener for local geodata imports: opens once with
/// <c>O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY</c>, checks <c>fstat</c> on that descriptor,
/// and verifies canonical <c>F_GETPATH</c> identity case-insensitively against any forbidden installation root
/// so symlinks, APFS casing variants, FIFOs, directories, and TOCTOU path swaps fail closed before any bytes are read.
/// </summary>
public sealed unsafe partial class MacLocalAssetFileOpener : ILocalAssetFileOpener
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const int ReadOnly = 0x0;
    private const int NonBlocking = 0x4;
    private const int DirectoryOnly = 0x0010_0000;
    private const int CloseOnExec = 0x0100_0000;
    private const int NoFollowAnywhere = 0x2000_0000;
    private const int FGetPath = 50;
    private const int MaxPathLen = 1024;
    private const int StatBytes = 144;
    private const int ModeOffset = 4;
    private const int SizeOffset = 96;
    private const ushort KindMask = 0xF000;
    private const ushort RegularFile = 0x8000;

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT & INV-SECRETS-ISOLATED
    // Open once without following links anywhere in the path, verify S_IFREG and size via fstat on the open fd,
    // and compare the kernel-resolved F_GETPATH case-insensitively against SwitchBoard's owned installation tree.
    public Result<Stream> OpenRegularNoFollow(string canonicalAbsolutePath, long maxBytes, string? forbiddenRootDirectory = null)
    {
        var invalid = new InvalidValueError("Invalid asset source or size.");
        if (string.IsNullOrWhiteSpace(canonicalAbsolutePath) || !Path.IsPathFullyQualified(canonicalAbsolutePath)
            || canonicalAbsolutePath.Any(char.IsControl)
            || Path.GetFullPath(canonicalAbsolutePath) != canonicalAbsolutePath)
        {
            return invalid;
        }

        var physicalPath = NormalizeMacPath(canonicalAbsolutePath);
        var fd = Open(physicalPath, ReadOnly | NonBlocking | CloseOnExec | NoFollowAnywhere);
        if (fd < 0)
        {
            return invalid;
        }

        var handle = new SafeFileHandle(fd, ownsHandle: true);
        try
        {
            Span<byte> stat = stackalloc byte[StatBytes];
            var rc = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? FStatIntel(fd, stat)
                : FStatArm(fd, stat);
            if (rc != 0)
            {
                handle.Dispose();
                return invalid;
            }

            if (!string.IsNullOrWhiteSpace(forbiddenRootDirectory))
            {
                if (!TryGetPath(fd, out var openedCanonicalPath)
                    || !TryResolveCanonicalDirectoryPath(forbiddenRootDirectory, out var canonicalForbiddenRoot))
                {
                    handle.Dispose();
                    return new SecurityViolationError("Could not confirm canonical path of local asset source or installation root.");
                }

                if (IsInsideTreeCaseInsensitive(openedCanonicalPath, canonicalForbiddenRoot))
                {
                    handle.Dispose();
                    return new SecurityViolationError("Refusing to import a file inside SwitchBoard's owned installation tree.");
                }
            }

            var mode = BitConverter.ToUInt16(stat[ModeOffset..]);
            var size = BitConverter.ToInt64(stat[SizeOffset..]);
            if ((mode & KindMask) != RegularFile || size <= 0 || size > maxBytes)
            {
                handle.Dispose();
                return invalid;
            }

            return new FileStream(handle, FileAccess.Read, 65536, isAsync: false);
        }
        catch
        {
            handle.Dispose();
            return invalid;
        }
    }

    internal static string NormalizeMacPath(string path) =>
        path.StartsWith("/var/", StringComparison.OrdinalIgnoreCase)
        || path.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase)
            ? "/private" + path
            : path;

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Fail closed if the installation root (or its nearest existing ancestor) cannot be canonically resolved via F_GETPATH.
    private static bool TryResolveCanonicalDirectoryPath(string directoryPath, out string canonicalPath)
    {
        canonicalPath = string.Empty;
        if (!Path.IsPathFullyQualified(directoryPath) || directoryPath.Any(char.IsControl))
        {
            return false;
        }

        var current = NormalizeMacPath(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath)));
        var suffixSegments = new Stack<string>();
        while (!string.IsNullOrEmpty(current))
        {
            var dirFd = Open(current, ReadOnly | NonBlocking | CloseOnExec | DirectoryOnly);
            if (dirFd >= 0)
            {
                try
                {
                    if (!TryGetPath(dirFd, out var resolved))
                    {
                        return false;
                    }

                    var combined = Path.TrimEndingDirectorySeparator(resolved);
                    while (suffixSegments.Count > 0)
                    {
                        combined = Path.Combine(combined, suffixSegments.Pop());
                    }

                    canonicalPath = combined;
                    return true;
                }
                finally
                {
                    _ = Close(dirFd);
                }
            }

            // Only walk up to an existing ancestor when the exact directory does not exist yet (ENOENT = 2).
            if (Marshal.GetLastPInvokeError() != 2)
            {
                return false;
            }

            var parent = Path.GetDirectoryName(current);
            var leaf = Path.GetFileName(current);
            if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(leaf))
            {
                return false;
            }

            suffixSegments.Push(leaf);
            current = parent;
        }

        return false;
    }

    private static bool TryGetPath(int fd, out string resolvedPath)
    {
        Span<byte> buffer = stackalloc byte[MaxPathLen];
        buffer.Clear();
        fixed (byte* pointer = buffer)
        {
            if (FcntlPtr(fd, FGetPath, pointer, 0, 0, 0, 0, 0, pointer) != 0)
            {
                resolvedPath = string.Empty;
                return false;
            }
        }

        var nul = buffer.IndexOf((byte)0);
        if (nul <= 0)
        {
            resolvedPath = string.Empty;
            return false;
        }

        resolvedPath = Encoding.UTF8.GetString(buffer[..nul]);
        return true;
    }

    private static bool IsInsideTreeCaseInsensitive(string candidatePath, string forbiddenRoot) =>
        string.Equals(candidatePath, forbiddenRoot, StringComparison.OrdinalIgnoreCase)
        || candidatePath.StartsWith(forbiddenRoot + "/", StringComparison.OrdinalIgnoreCase);

    [LibraryImport(LibSystem, EntryPoint = "open", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "close", SetLastError = true)]
    private static partial int Close(int fd);

    [LibraryImport(LibSystem, EntryPoint = "fcntl", SetLastError = true)]
    private static partial int FcntlPtr(int fd, int cmd, void* intelPtr, nint p1, nint p2, nint p3, nint p4, nint p5, void* armPtr);

    [LibraryImport(LibSystem, EntryPoint = "fstat", SetLastError = true)]
    private static partial int FStatArm(int fd, Span<byte> stat);

    [LibraryImport(LibSystem, EntryPoint = "fstat$INODE64", SetLastError = true)]
    private static partial int FStatIntel(int fd, Span<byte> stat);
}
