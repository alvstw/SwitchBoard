using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Kernel;
using SwitchBoard.Release;

namespace SwitchBoard.Daemon.Http;

internal sealed partial class DashboardStaticAssets(string root)
{
    private const int MaxBytes = 8 * 1024 * 1024;
    private const int ChunkBytes = 32 * 1024;
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const int NonBlocking = 0x4, DirectoryOnly = 0x00100000, CloseOnExec = 0x01000000, NoFollowAnywhere = 0x20000000;
    private const int ReadOnly = NonBlocking | CloseOnExec | NoFollowAnywhere;

    internal static DashboardStaticAssets? Create(DaemonOptions options)
    {
        if (options.DashboardRootPath is not { } path || string.IsNullOrWhiteSpace(path) || path.Any(char.IsControl))
            return null;

        try
        {
            path = DaemonOptions.PhysicalPath(Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)));
            if (path == "/") return null;
            // The installer switches "current" between releases. Accept only its exact, single-hop target.
            const string current = DaemonOptions.InstallationRoot + "/current";
            if (options.SandboxRoot is null && path == current + "/dashboard" &&
                new DirectoryInfo(current).LinkTarget is { } target)
            {
                if (Path.GetDirectoryName(target) != DaemonOptions.InstallationRoot + "/releases" ||
                    ReleaseVersion.Parse(Path.GetFileName(target)).IsFailure) return null;
                path = Path.Combine(target, "dashboard");
            }
            return new DashboardStaticAssets(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    internal async ValueTask<bool> TryServeAsync(HttpContext http)
    {
        var request = http.Request;
        if (request.Path.StartsWithSegments("/v1") || request.Path.StartsWithSegments("/health") ||
            !IsClean(request)) return false;

        // SECURITY INVARIANT: INV-STATIC-CONTAINED
        // Darwin O_NOFOLLOW_ANY rejects links in every component, including the bundle root.
        // Anchor the second lookup to that directory and inspect and read the same descriptor.
        using var directory = new SafeFileHandle(Open(root, ReadOnly | DirectoryOnly), ownsHandle: true);
        if (directory.IsInvalid) return false;
        if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method))
        {
            http.Response.Headers.Allow = "GET, HEAD";
            http.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return true;
        }
        if (http.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true || request.ContentLength > 0)
        {
            await SecurityMiddleware.FailAsync(http, new ProtocolViolationError("Static requests cannot have a body."));
            return true;
        }

        var asset = request.Path.StartsWithSegments("/assets");
        var relative = request.Path.Value![1..];
        var fallback = !asset && !relative.Contains('.');
        if (fallback) relative = "index.html";
        if (ContentType(Path.GetExtension(relative)) is not { } type ||
            !Path.GetFullPath(relative, root).StartsWith(root + "/", StringComparison.Ordinal)) return false;

        using var file = new SafeFileHandle(OpenAt(directory, relative, ReadOnly), ownsHandle: true);
        if (file.IsInvalid) return false;
        var result = RuntimeInformation.ProcessArchitecture == Architecture.X64
            ? StatusIntel(file, out var status) : Status(file, out status);
        if (result != 0 || (status.Mode & 0xf000) != 0x8000 || status.Size is < 0 or > MaxBytes) return false;

        var response = http.Response;
        response.ContentType = type;
        response.ContentLength = status.Size;
        response.Headers.CacheControl = fallback ? "no-store" : asset ? "public, max-age=31536000, immutable" : "no-cache";
        if (HttpMethods.IsHead(request.Method)) return true;

        // Limit reads to the verified length even if the file grows during the transfer.
        var writer = response.BodyWriter;
        for (long offset = 0; offset < status.Size;)
        {
            var count = (int)Math.Min(ChunkBytes, status.Size - offset);
            var read = await RandomAccess.ReadAsync(file, writer.GetMemory(count)[..count], offset, http.RequestAborted);
            if (read == 0)
            {
                http.Abort();
                break;
            }
            writer.Advance(read);
            offset += read;
            var flush = await writer.FlushAsync(http.RequestAborted);
            if (flush.IsCompleted || flush.IsCanceled) break;
        }
        return true;
    }

    private static bool IsClean(HttpRequest request)
    {
        // Kestrel can remove dot segments before routing. Check the original path as well, excluding the query.
        var raw = request.HttpContext.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(raw) || request.Path.Value is not { } path) return false;
        var query = raw.IndexOf('?');
        var original = raw.AsSpan(0, query < 0 ? raw.Length : query);
        return CleanPath(original) && CleanPath(path) && !path.Contains('%') && !path.Any(char.IsControl) &&
            !original.Contains("%2e", StringComparison.OrdinalIgnoreCase) &&
            !original.Contains("%2f", StringComparison.OrdinalIgnoreCase) &&
            !original.Contains("%5c", StringComparison.OrdinalIgnoreCase);
    }

    private static bool CleanPath(ReadOnlySpan<char> path) =>
        path.StartsWith("/") && !path.Contains("//", StringComparison.Ordinal) &&
        !path.Contains("/.", StringComparison.Ordinal) && !path.Contains("..", StringComparison.Ordinal) &&
        !path.Contains('\\');

    private static string? ContentType(string extension) => extension switch
    {
        ".html" => "text/html; charset=utf-8",
        ".js" or ".mjs" => "text/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".svg" => "image/svg+xml",
        ".png" => "image/png",
        ".ico" => "image/x-icon",
        ".woff2" => "font/woff2",
        ".json" or ".map" => "application/json; charset=utf-8",
        ".txt" => "text/plain; charset=utf-8",
        _ => null,
    };

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct FileStatus
    {
        [FieldOffset(4)] internal ushort Mode;
        [FieldOffset(96)] internal long Size;
    }

    [LibraryImport(LibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "openat", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int OpenAt(SafeFileHandle directory, string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "fstat")]
    private static partial int Status(SafeFileHandle file, out FileStatus status);

    [LibraryImport(LibSystem, EntryPoint = "fstat$INODE64")]
    private static partial int StatusIntel(SafeFileHandle file, out FileStatus status);
}
