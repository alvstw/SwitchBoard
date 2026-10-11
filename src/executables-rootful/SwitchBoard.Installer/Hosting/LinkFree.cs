using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SwitchBoard.Installer.Hosting;

/// <summary>
/// Reading and removing as root in a place that another account can write, where that account may put a
/// symbolic link in the way at any moment, also between a look and the act that follows it.
/// </summary>
// SECURITY INVARIANT: root follows no symbolic link here, and decides by what it has open, not by a name. A
// file is opened first, by a call that fails on a link anywhere on the way, and only then examined, through
// the descriptor that is read: a regular file, known by exactly one name. A directory is listed and emptied
// through its own descriptor, entry by entry, so nothing outside it can be reached by swapping what a name
// points at. A look at a name followed by an open of that name would leave a moment to change it in between.
internal static class LinkFree
{
    /// <summary>How deep a directory that is removed may go. Each level holds one descriptor open.</summary>
    public const int DeepestRemoval = 64;

    private const int Megabyte = 1024 * 1024;
    private const int Unhindered = Native.ReadOnly | Native.NonBlocking | Native.CloseOnExec;

    public static Adopted Read(string path, long limit)
    {
        var descriptor = Native.Open(path, Unhindered | Native.NoFollowAnywhere);
        if (descriptor < 0)
        {
            return NotOpened(path, Marshal.GetLastPInvokeError());
        }

        using var file = new SafeFileHandle(descriptor, ownsHandle: true);
        return Native.Status(descriptor, out var status) == 0
            ? ReadOpened(file, status, path, limit)
            : new Adopted.Refused($"{Plain(path)} could not be examined (error {Marshal.GetLastPInvokeError()}).");
    }

    public static IReadOnlyList<AdoptedEntry> ReadTree(string directory, AdoptionLimits limits)
    {
        var entries = new List<AdoptedEntry>();
        var descriptor = Native.Open(directory, Unhindered | Native.DirectoryOnly | Native.NoFollowAnywhere);
        if (descriptor < 0)
        {
            var error = Marshal.GetLastPInvokeError();
            if (error != Native.NoSuchEntry)
            {
                // Asked for as a directory, a link may be answered as "not a directory". It is named as what it is.
                entries.Add(new AdoptedEntry(string.Empty, error == Native.NotADirectory
                    ? new Adopted.Refused(LinkOnTheWayTo(directory) ?? $"{Plain(directory)} is not a directory.")
                    : NotOpened(directory, error)));
            }

            return entries;
        }

        Walk(descriptor, directory, string.Empty, 1, entries, new Budget(directory, limits));
        return entries;
    }

    public static void Remove(string path)
    {
        var above = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(above))
        {
            throw new IOException($"{path} has no directory above it and is not removed.");
        }

        // The directory above belongs to whoever asked. What is removed is an entry of it, by name.
        var descriptor = Native.Open(above, Native.ReadOnly | Native.DirectoryOnly | Native.CloseOnExec);
        if (descriptor < 0)
        {
            var error = Marshal.GetLastPInvokeError();
            if (error == Native.NoSuchEntry)
            {
                return;
            }

            throw new IOException($"{above} could not be opened (error {error}).");
        }

        try
        {
            RemoveEntry(descriptor, Path.GetFileName(path), path, 1);
        }
        finally
        {
            _ = Native.Close(descriptor);
        }
    }

    /// <summary>A name as it may be shown: whoever made the file chose it, so nothing in it steers a terminal.</summary>
    internal static string Plain(string name) => string.Create(name.Length, name, static (shown, original) =>
    {
        for (var index = 0; index < original.Length; index++)
        {
            shown[index] = char.IsControl(original[index]) ? '?' : original[index];
        }
    });

    private static void Walk(int descriptor, string path, string relative, int depth, List<AdoptedEntry> entries, Budget budget)
    {
        // One name more than may still be read is enough to know that there are too many, however many there are.
        using var listing = Listing.Of(descriptor, path, budget.EntriesLeft + 1);
        if (budget.Count(listing.Names.Count, path) is { } tooMany)
        {
            entries.Add(new AdoptedEntry(relative, tooMany));
            return;
        }

        foreach (var name in listing.Names)
        {
            if (budget.Spent)
            {
                return;
            }

            var (childPath, childRelative) = (Path.Combine(path, name), relative.Length == 0 ? name : $"{relative}/{name}");
            var child = Native.OpenAt(descriptor, name, Unhindered | Native.NoFollow);
            if (child < 0)
            {
                // What has gone since it was listed was not met.
                var error = Marshal.GetLastPInvokeError();
                if (error != Native.NoSuchEntry)
                {
                    entries.Add(new AdoptedEntry(childRelative, error == Native.SymbolicLinkMet
                        ? new Adopted.Refused($"{Plain(childPath)} is a symbolic link.")
                        : NotOpened(childPath, error)));
                }

                continue;
            }

            if (Native.Status(child, out var status) != 0)
            {
                entries.Add(new AdoptedEntry(childRelative, new Adopted.Refused($"{Plain(childPath)} could not be examined (error {Marshal.GetLastPInvokeError()}).")));
                _ = Native.Close(child);
            }
            else if (!status.IsDirectory)
            {
                using var file = new SafeFileHandle(child, ownsHandle: true);
                entries.Add(new AdoptedEntry(childRelative, budget.Spend(status, childPath) ?? ReadOpened(file, status, childPath, budget.Limits.FileBytes)));
            }
            else if (depth >= budget.Limits.TreeDepth)
            {
                entries.Add(new AdoptedEntry(childRelative, new Adopted.Refused($"{Plain(childPath)} is more than {budget.Limits.TreeDepth} directories deep.")));
                _ = Native.Close(child);
            }
            else
            {
                Walk(child, childPath, childRelative, depth + 1, entries, budget);
            }
        }
    }

    private static Adopted ReadOpened(SafeFileHandle file, FileStatus status, string path, long limit)
    {
        if (!status.IsRegularFile)
        {
            return new Adopted.Refused($"{Plain(path)} is {status.Kind}, not a regular file.");
        }

        if (status.Links != 1)
        {
            return new Adopted.Refused(status.Links == 0
                ? $"{Plain(path)} was removed while it was being opened."
                : $"{Plain(path)} has {status.Links} links: the same file is known by another name.");
        }

        if (status.Size > limit)
        {
            return new Adopted.Refused($"{Plain(path)} is larger than {Size(limit)}.");
        }

        // What another process holds locked for itself is not read around the lock.
        if (Native.Lock((int)file.DangerousGetHandle(), Native.SharedLock | Native.LockWithoutWaiting) != 0 && Marshal.GetLastPInvokeError() == Native.WouldBlock)
        {
            return new Adopted.Held();
        }

        try
        {
            var content = new byte[status.Size];
            var read = 0;
            while (read < content.Length && RandomAccess.Read(file, content.AsSpan(read), read) is > 0 and var more)
            {
                read += more;
            }

            // One byte past the size that was examined: a file of that size has none.
            return read == content.Length && RandomAccess.Read(file, new byte[1], read) == 0
                ? new Adopted.Content(content)
                : new Adopted.Refused($"{Plain(path)} changed while it was being read.");
        }
        catch (IOException failure)
        {
            return new Adopted.Refused($"{Plain(path)} could not be read ({failure.Message}).");
        }
    }

    private static Adopted NotOpened(string path, int error) => error switch
    {
        Native.NoSuchEntry or Native.NotADirectory => new Adopted.Missing(),
        Native.SymbolicLinkMet => new Adopted.Refused(LinkOnTheWayTo(path) ?? $"A symbolic link was met on the way to {Plain(path)}."),
        Native.AccessDenied or Native.NotPermitted => new Adopted.Refused($"{Plain(path)} may not be read by whoever runs this."),
        _ => new Adopted.Refused($"{Plain(path)} could not be opened (error {error})."),
    };

    // Names the link for the message, or null when none is found now. The open has already failed: nothing is
    // decided by this second look.
    private static string? LinkOnTheWayTo(string path)
    {
        var reached = string.Empty;
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            reached = $"{reached}/{part}";
            string? target;
            try
            {
                target = new FileInfo(reached).LinkTarget;
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                break;
            }

            if (target is not null)
            {
                return reached == path
                    ? $"{Plain(path)} is a symbolic link, to {Plain(target)}."
                    : $"{Plain(reached)}, on the way to {Plain(path)}, is a symbolic link, to {Plain(target)}.";
            }
        }

        return null;
    }

    private static void RemoveEntry(int directory, string name, string path, int depth)
    {
        const int Looks = 3;
        for (var look = 0; look < Looks; look++)
        {
            // Opened as a directory and as nothing else, without following: what answers is a real directory,
            // and it is the one that is emptied, whatever the name points at a moment later.
            var inside = Native.OpenAt(directory, name, Native.ReadOnly | Native.DirectoryOnly | Native.NoFollow | Native.NonBlocking | Native.CloseOnExec);
            if (inside >= 0)
            {
                if (depth > DeepestRemoval)
                {
                    _ = Native.Close(inside);
                    throw new IOException($"{Plain(path)} is more than {DeepestRemoval} directories deep and was not removed.");
                }

                using (var listing = Listing.Of(inside, path, int.MaxValue))
                {
                    foreach (var entry in listing.Names)
                    {
                        RemoveEntry(inside, entry, Path.Combine(path, entry), depth + 1);
                    }
                }

                if (Native.UnlinkAt(directory, name, Native.RemoveDirectory) == 0)
                {
                    return;
                }

                // No longer a directory, or no longer empty: it is looked at again, a few times at most.
                switch (Marshal.GetLastPInvokeError())
                {
                    case Native.NoSuchEntry:
                        return;
                    case Native.NotADirectory or Native.NotEmpty:
                        continue;
                    case var error:
                        throw new IOException($"{Plain(path)} could not be removed (error {error}).");
                }
            }

            switch (Marshal.GetLastPInvokeError())
            {
                case Native.NoSuchEntry:
                    return;
                case Native.NotADirectory or Native.SymbolicLinkMet:
                    break;
                case var error:
                    throw new IOException($"{Plain(path)} could not be opened to be removed (error {error}).");
            }

            // A file, or a link: the entry is removed, and a link is not followed.
            if (Native.UnlinkAt(directory, name, 0) == 0)
            {
                return;
            }

            switch (Marshal.GetLastPInvokeError())
            {
                case Native.NoSuchEntry:
                    return;
                case Native.NotPermitted or Native.IsADirectory:
                    continue;
                case var error:
                    throw new IOException($"{Plain(path)} could not be removed (error {error}).");
            }
        }

        throw new IOException($"{Plain(path)} could not be removed: the system refused, or it kept changing while it was being emptied.");
    }

    /// <summary>What a directory holds, read through its own descriptor, which the listing then owns.</summary>
    private sealed class Listing : IDisposable
    {
        private readonly nint _handle;

        private Listing(nint handle, IReadOnlyList<string> names) => (_handle, Names) = (handle, names);

        public IReadOnlyList<string> Names { get; }

        public static Listing Of(int descriptor, string path, int most)
        {
            var handle = Native.ListingOf(descriptor);
            if (handle == 0)
            {
                var error = Marshal.GetLastPInvokeError();
                _ = Native.Close(descriptor);
                throw new IOException($"{Plain(path)} could not be listed (error {error}).");
            }

            try
            {
                var names = new List<string>();
                while (names.Count < most && Native.NextName(handle) is { } name)
                {
                    names.Add(name);
                }

                names.Sort(StringComparer.Ordinal);
                return new Listing(handle, names);
            }
            catch
            {
                _ = Native.CloseListing(handle);
                throw;
            }
        }

        public void Dispose() => _ = Native.CloseListing(_handle);
    }

    /// <summary>How much of a directory has been read against what may be.</summary>
    private sealed class Budget(string directory, AdoptionLimits limits)
    {
        private int _entries;
        private long _bytes;

        public AdoptionLimits Limits => limits;

        public int EntriesLeft => limits.TreeEntries - _entries;

        /// <summary>Set once a limit is reached: nothing further is read.</summary>
        public bool Spent { get; private set; }

        /// <summary>Counts what one directory holds. Null when it may be read, else what stops the reading there.</summary>
        public Adopted? Count(int names, string path)
        {
            if (names > EntriesLeft)
            {
                Spent = true;
                return new Adopted.Refused($"{Plain(directory)} holds more than {limits.TreeEntries} files and directories. Nothing from {Plain(path)} on was read.");
            }

            _entries += names;
            return null;
        }

        /// <summary>Counts one file's size. Null when it may be read, else what stops the reading there.</summary>
        public Adopted? Spend(FileStatus status, string path)
        {
            if (!status.IsRegularFile || status.Size > limits.FileBytes)
            {
                return null;
            }

            if (_bytes + status.Size > limits.TreeBytes)
            {
                Spent = true;
                return new Adopted.Refused($"{Plain(directory)} holds more than {Size(limits.TreeBytes)}. Nothing from {Plain(path)} on was read.");
            }

            _bytes += status.Size;
            return null;
        }
    }

    private static string Size(long bytes) => bytes >= Megabyte ? $"{bytes / Megabyte} MB" : $"{bytes} bytes";
}
