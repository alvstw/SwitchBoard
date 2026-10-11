namespace SwitchBoard.Machine.MacOS.Tests.Fakes;

/// <summary>
/// A folder of a test's own, named by its real path. On a Mac the temporary folder is reached through /var,
/// which is a link, and a file under a link is exactly what the code under test refuses to read.
/// </summary>
internal sealed class TemporaryFolder : IDisposable
{
    public TemporaryFolder()
    {
        var made = Directory.CreateTempSubdirectory("switchboard-machine-tests-").FullName;
        Path = made.StartsWith("/var/", StringComparison.Ordinal) || made.StartsWith("/tmp/", StringComparison.Ordinal) ? "/private" + made : made;
    }

    public string Path { get; }

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public string Write(string name, string text) => Write(name, System.Text.Encoding.UTF8.GetBytes(text));

    public string Write(string name, byte[] bytes)
    {
        var file = File(name);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(file)!);
        System.IO.File.WriteAllBytes(file, bytes);
        return file;
    }

    public void Dispose()
    {
        // A test may have taken its own right to read something away.
        foreach (var entry in Directory.EnumerateFileSystemEntries(Path, "*", SearchOption.AllDirectories))
        {
            if (new FileInfo(entry).LinkTarget is null)
            {
                System.IO.File.SetUnixFileMode(entry, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        Directory.Delete(Path, recursive: true);
    }
}
