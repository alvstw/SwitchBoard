using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Kernel;
using SwitchBoard.Release;
using static SwitchBoard.Cli.CliDarwinNative;

namespace SwitchBoard.Cli;

internal sealed record VerifiedInstaller(string Path, ReleaseVersion Version);

internal static class InstalledInstaller
{
    private const string LiveBaseDir = "/Library/Application Support/SwitchBoard";

    // SECURITY INVARIANT: INV-INSTALLER-ISOLATED, PRES-ROOT-PLACEMENT.
    // Never execute an installer binary extracted from user-writable cache and never trust a
    // symlink inside a potentially user-writable /usr/local/bin. Resolve SwitchBoard's own
    // root-owned 'current' symlink into its canonical, symlink-free release slot path via pinned
    // directory descriptors, verifying root ownership, regular single-link executable mode, and
    // absence of group/world write and setuid/setgid bits before invoking /usr/bin/sudo.
    internal static Result<VerifiedInstaller> ResolveAndVerify(string? sandboxRoot) =>
        ResolveAndVerify(sandboxRoot, requireRootOwnership: sandboxRoot is null);

    internal static Result<VerifiedInstaller> ResolveAndVerify(string? sandboxRoot, bool requireRootOwnership)
    {
        string rawBaseDir;
        if (sandboxRoot is null)
        {
            rawBaseDir = LiveBaseDir;
        }
        else
        {
            var normalizedSandbox = Path.TrimEndingDirectorySeparator(Path.GetFullPath(sandboxRoot));
            if (string.IsNullOrEmpty(normalizedSandbox) || normalizedSandbox == "/")
            {
                return new InvalidValueError("Choose a sandbox directory other than /.");
            }

            rawBaseDir = normalizedSandbox + LiveBaseDir;
        }

        var expandedBaseDir = ExpandKnownAlias(rawBaseDir);
        SafeFileHandle? baseDirHandle = null;
        try
        {
            if (sandboxRoot is null)
            {
                const string notInstalled = "SwitchBoard is not installed on this Mac. Install it first before running switchboard upgrade.";
                var rootCheck = FinishOpenDirectory(Open("/", OpenNoFollowAnyDirFlags), "/", requireRootOwnership, notInstalled);
                if (rootCheck.TryGetError(out var rootErr))
                {
                    return rootErr;
                }

                using var rootHandle = rootCheck.Value;
                var libraryCheck = FinishOpenDirectory(
                    OpenAt(rootHandle, "Library", OpenNoFollowDirFlags), "/Library", requireRootOwnership, notInstalled);
                if (libraryCheck.TryGetError(out var libraryErr))
                {
                    return libraryErr;
                }

                using var libraryHandle = libraryCheck.Value;
                var appSupportCheck = FinishOpenDirectory(
                    OpenAt(libraryHandle, "Application Support", OpenNoFollowDirFlags),
                    "/Library/Application Support",
                    requireRootOwnership,
                    notInstalled);
                if (appSupportCheck.TryGetError(out var appSupportErr))
                {
                    return appSupportErr;
                }

                using var appSupportHandle = appSupportCheck.Value;
                var liveBaseCheck = FinishOpenDirectory(
                    OpenAt(appSupportHandle, "SwitchBoard", OpenNoFollowDirFlags),
                    LiveBaseDir,
                    requireRootOwnership,
                    notInstalled);
                if (liveBaseCheck.TryGetError(out var liveBaseErr))
                {
                    return liveBaseErr;
                }

                baseDirHandle = liveBaseCheck.Value;
            }
            else
            {
                var sandboxBaseCheck = FinishOpenDirectory(
                    Open(expandedBaseDir, OpenNoFollowAnyDirFlags),
                    expandedBaseDir,
                    requireRootOwnership,
                    "No SwitchBoard installation was found in the sandbox root.");
                if (sandboxBaseCheck.TryGetError(out var baseErr))
                {
                    return baseErr;
                }

                baseDirHandle = sandboxBaseCheck.Value;
            }

            if (FstatAt(baseDirHandle, "current", out var linkStatus, AtSymlinkNoFollow) != 0)
            {
                return Marshal.GetLastPInvokeError() == ErrnoNoEntry
                    ? new NotFoundError("SwitchBoard is not installed on this Mac (missing current release link).")
                    : new SecurityViolationError("Could not inspect SwitchBoard's current release link.");
            }

            if ((linkStatus.Mode & KindMask) != SymlinkKind)
            {
                return new SecurityViolationError("SwitchBoard's current release entry is not a symbolic link.");
            }

            if (requireRootOwnership && linkStatus.Owner != 0)
            {
                return new SecurityViolationError("SwitchBoard's current release link is not owned by root.");
            }

            var targetResult = ReadLinkTarget(baseDirHandle, "current");
            if (targetResult.TryGetError(out var targetErr))
            {
                return targetErr;
            }

            var linkTarget = targetResult.Value;
            var expandedReleasesPrefix = expandedBaseDir + "/releases/";
            var rawReleasesPrefix = rawBaseDir + "/releases/";
            string versionSegment;
            if (linkTarget.StartsWith(expandedReleasesPrefix, StringComparison.Ordinal))
            {
                versionSegment = linkTarget[expandedReleasesPrefix.Length..];
            }
            else if (sandboxRoot is not null && linkTarget.StartsWith(rawReleasesPrefix, StringComparison.Ordinal))
            {
                versionSegment = linkTarget[rawReleasesPrefix.Length..];
            }
            else
            {
                return new SecurityViolationError("SwitchBoard's current release link points outside the releases directory.");
            }

            if (versionSegment.Contains('/') || versionSegment.Contains('\\') ||
                !ReleaseVersion.Parse(versionSegment).TryGetValue(out var parsedVersion))
            {
                return new SecurityViolationError("SwitchBoard's current release link does not name a valid release version.");
            }

            const string incompleteMessage = "SwitchBoard's installed release directory is incomplete. Run sudo switchboard-installer repair.";
            var releasesCheck = FinishOpenDirectory(
                OpenAt(baseDirHandle, "releases", OpenNoFollowDirFlags), "releases", requireRootOwnership, incompleteMessage);
            if (releasesCheck.TryGetError(out var releasesErr))
            {
                return releasesErr;
            }

            using var releasesHandle = releasesCheck.Value;
            var slotCheck = FinishOpenDirectory(
                OpenAt(releasesHandle, versionSegment, OpenNoFollowDirFlags), versionSegment, requireRootOwnership, incompleteMessage);
            if (slotCheck.TryGetError(out var slotErr))
            {
                return slotErr;
            }

            using var slotHandle = slotCheck.Value;
            var binCheck = FinishOpenDirectory(
                OpenAt(slotHandle, "bin", OpenNoFollowDirFlags), "bin", requireRootOwnership, incompleteMessage);
            if (binCheck.TryGetError(out var binDirErr))
            {
                return binDirErr;
            }

            using var binHandle = binCheck.Value;
            if (FstatAt(binHandle, "switchboard-installer", out var binStatus, AtSymlinkNoFollow) != 0)
            {
                return Marshal.GetLastPInvokeError() == ErrnoNoEntry
                    ? new NotFoundError("Installed switchboard-installer binary is missing. Run sudo switchboard-installer repair.")
                    : new SecurityViolationError("Could not inspect the installed switchboard-installer binary.");
            }

            if (ValidateBinaryStatus(binStatus, requireRootOwnership).TryGetError(out var binErr))
            {
                return binErr;
            }

            var installerPath = expandedBaseDir + "/releases/" + versionSegment + "/bin/switchboard-installer";
            return new VerifiedInstaller(installerPath, parsedVersion);
        }
        finally
        {
            baseDirHandle?.Dispose();
        }
    }

    internal static UnitResult ValidateBinaryStatus(FileStatus binStatus, bool requireRootOwnership)
    {
        if ((binStatus.Mode & KindMask) != RegularKind || binStatus.Links != 1)
        {
            return new SecurityViolationError("Installed switchboard-installer must be a regular file without links.");
        }

        if ((binStatus.Mode & OwnerExecute) == 0)
        {
            return new SecurityViolationError("Installed switchboard-installer is not executable.");
        }

        if ((binStatus.Mode & GroupOrOtherWrite) != 0)
        {
            return new SecurityViolationError("Refusing a group- or world-writable switchboard-installer binary.");
        }

        if ((binStatus.Mode & SetUidOrGid) != 0)
        {
            return new SecurityViolationError("Refusing a setuid or setgid switchboard-installer binary.");
        }

        if (requireRootOwnership && binStatus.Owner != 0)
        {
            return new SecurityViolationError("Refusing a switchboard-installer binary not owned by root.");
        }

        return UnitResult.Success();
    }

    internal static async Task<int> RunUpgradeProcessAsync(
        string? sandboxRoot,
        string verifiedInstallerPath,
        IReadOnlyList<string> installerArgs,
        CancellationToken ct)
    {
        ProcessStartInfo start;
        if (sandboxRoot is null)
        {
            // SECURITY INVARIANT: INV-INSTALLER-ISOLATED. Fixed absolute /usr/bin/sudo with '--'
            // and fixed ArgumentList (never a shell), inheriting the caller's TTY for password/Touch ID.
            start = new ProcessStartInfo("/usr/bin/sudo") { UseShellExecute = false };
            start.ArgumentList.Add("--");
            start.ArgumentList.Add(verifiedInstallerPath);
        }
        else
        {
            start = new ProcessStartInfo(verifiedInstallerPath) { UseShellExecute = false };
            start.ArgumentList.Add("--sandbox-root");
            start.ArgumentList.Add(sandboxRoot);
        }

        foreach (var arg in installerArgs)
        {
            start.ArgumentList.Add(arg);
        }

        try
        {
            using var process = Process.Start(start);
            if (process is null)
            {
                return -1;
            }

            await process.WaitForExitAsync(ct);
            return process.ExitCode;
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException)
        {
            return -1;
        }
    }

    private static Result<string> ReadLinkTarget(SafeFileHandle baseDirHandle, string name)
    {
        Span<byte> buffer = stackalloc byte[MaxPathLen + 1];
        var length = ReadLinkAt(baseDirHandle, name, buffer, (nuint)buffer.Length);
        if (length <= 0 || length >= buffer.Length)
        {
            return new SecurityViolationError("Could not read SwitchBoard's current release link target.");
        }

        string linkTarget;
        try
        {
            linkTarget = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(buffer[..(int)length]);
        }
        catch (DecoderFallbackException)
        {
            return new SecurityViolationError("SwitchBoard's current release link target is invalid.");
        }

        return CliOutput.IsSingleLine(linkTarget)
            ? linkTarget
            : new SecurityViolationError("SwitchBoard's current release link target is invalid.");
    }

    private static Result<SafeFileHandle> FinishOpenDirectory(
        int fd, string label, bool requireRootOwnership, string notFoundMessage)
    {
        if (fd < 0)
        {
            return Marshal.GetLastPInvokeError() == ErrnoNoEntry
                ? new NotFoundError(notFoundMessage)
                : new SecurityViolationError($"Could not inspect installation directory '{label}'.");
        }

        var handle = new SafeFileHandle(fd, ownsHandle: true);
        if (Fstat(handle, out var status) != 0)
        {
            handle.Dispose();
            return new SecurityViolationError($"Could not inspect installation directory '{label}'.");
        }

        if ((status.Mode & KindMask) != DirKind)
        {
            handle.Dispose();
            return new SecurityViolationError($"Installation directory '{label}' must be a directory, not a symbolic link or special file.");
        }

        if ((status.Mode & GroupOrOtherWrite) != 0)
        {
            handle.Dispose();
            return new SecurityViolationError($"Refusing a group- or world-writable installation directory '{label}'.");
        }

        if (requireRootOwnership && status.Owner != 0)
        {
            handle.Dispose();
            return new SecurityViolationError($"Refusing an installation directory not owned by root: '{label}'.");
        }

        return handle;
    }
}
