namespace SwitchBoard.Transport;

/// <summary>
/// The directory a program on a Mac gives the system's cryptography for the key it serves with.
/// </summary>
/// <remarks>
/// A Mac serves TLS only from a key store of its own kind. The runtime makes one for each key a program
/// serves with: a file in the temporary directory, named by chance, locked with a password that nothing
/// keeps, with an empty file beside it that the system locks it by. Both are deleted when the certificate is
/// disposed of, and both are left behind by a program that is killed. So an installed program is given a
/// directory nobody else can enter, has the runtime use it for everything temporary, and empties it when it
/// starts: one store while it runs, and nothing that lingers.
/// </remarks>
public static class ServingKeyScratch
{
    // SECURITY INVARIANT: the directory is emptied at every start, so it is one that can only be scratch. It
    // has this name and no other, nobody but its own account can enter it, and it is no link. A setting that
    // named the store's directory, or anything else worth keeping, is refused before a file is touched.
    /// <summary>The name such a directory has. One by any other name is not taken.</summary>
    public const string DirectoryName = "scratch";

    private const string TemporaryDirectoryVariable = "TMPDIR";

    private const UnixFileMode ForOthers =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>Says everything that keeps a directory from being a program's own scratch. Nothing said: it may be.</summary>
    public static IReadOnlyList<string> Violations(string directory)
    {
        ArgumentNullException.ThrowIfNull(directory);

        if (!Path.IsPathFullyQualified(directory))
        {
            return [$"'{directory}' is not a full path."];
        }

        var found = new DirectoryInfo(directory);
        if (!found.Exists)
        {
            return [$"'{directory}' is not a directory that exists."];
        }

        var violations = new List<string>();
        if (!string.Equals(found.Name, DirectoryName, StringComparison.Ordinal))
        {
            violations.Add($"'{directory}' is not named '{DirectoryName}'. What is emptied at every start has that name and no other.");
        }

        if (found.LinkTarget is not null)
        {
            violations.Add($"'{directory}' is a link.");
        }

        // What the directory holds is a key, locked. Nobody but the program's own account may list it, enter
        // it, or put a file in it.
        if ((found.UnixFileMode & ForOthers) != 0)
        {
            violations.Add($"'{directory}' can be entered by others than its own account.");
        }

        return violations;
    }

    /// <summary>
    /// Empties a directory of what an earlier run left and has the runtime keep its key stores, and everything
    /// else that is temporary, there from now on. It is called once, before anything is served.
    /// </summary>
    /// <returns>How many things it removed.</returns>
    /// <exception cref="InvalidOperationException">The directory is not one a program may use so.</exception>
    public static int Take(string directory)
    {
        var violations = Violations(directory);
        if (violations.Count > 0)
        {
            throw new InvalidOperationException(string.Join(' ', violations));
        }

        var removed = 0;
        foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
        {
            // A link is removed and never followed; a directory goes with what is in it, links in it likewise.
            if (entry is DirectoryInfo below && below.LinkTarget is null)
            {
                below.Delete(recursive: true);
            }
            else
            {
                entry.Delete();
            }

            removed++;
        }

        // The runtime asks for the temporary directory each time it makes a key store, by this name.
        Environment.SetEnvironmentVariable(TemporaryDirectoryVariable, directory);
        return removed;
    }
}
