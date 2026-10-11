using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Release;

public sealed record ManifestFile(string Path, string Sha256, bool Executable);

/// <summary>What a release bundle contains: every file by relative path, with the hash it must have.</summary>
public sealed record ReleaseManifest(string Version, IReadOnlyList<ManifestFile> Files)
{
    public const string FileName = "manifest.json";

    public static ReleaseManifest Parse(byte[] json) =>
        JsonSerializer.Deserialize(json, InstallerJsonContext.Default.ReleaseManifest)
        ?? throw new InvalidDataException("The release manifest is empty.");

    public byte[] ToJson() => JsonSerializer.SerializeToUtf8Bytes(this, InstallerJsonContext.Default.ReleaseManifest);

    /// <summary>Describes a directory as it is now. Used when a bundle is built.</summary>
    public static ReleaseManifest Describe(string version, string directory, Func<string, bool> isExecutable) => new(
        version,
        [
            .. Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
                .Select(file => System.IO.Path.GetRelativePath(directory, file).Replace('\\', '/'))
                .Where(path => path != FileName && !IsFinderMetadata(path))
                .Order(StringComparer.Ordinal)
                .Select(path => new ManifestFile(path, Hash(File.ReadAllBytes(System.IO.Path.Combine(directory, path))), isExecutable(path))),
        ]);

    // SECURITY INVARIANT: a bundle is installed only if it is exactly what its manifest says: every listed file
    // present with its hash, and no file that is not listed. The installer runs as root, so it never installs
    // something it was not told to expect.
    public IReadOnlyList<string> Verify(ISystem system, string directory)
    {
        var problems = new List<string>();
        if (!IsSafeVersion(Version))
        {
            problems.Add($"The version '{Version}' is not a plain version name.");
        }

        var listed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in Files)
        {
            listed.Add(file.Path);
            if (!IsSafeRelativePath(file.Path))
            {
                problems.Add($"{file.Path}: not a plain relative path.");
                continue;
            }

            var path = System.IO.Path.Combine(directory, file.Path);
            if (!system.SourceExists(path))
            {
                problems.Add($"{file.Path}: missing.");
            }
            else if (!string.Equals(Hash(system.ReadSourceFile(path)), file.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                problems.Add($"{file.Path}: does not match its recorded hash.");
            }
        }

        foreach (var present in system.ListSourceFiles(directory))
        {
            var relative = System.IO.Path.GetRelativePath(directory, present).Replace('\\', '/');
            if (relative != FileName && !IsFinderMetadata(relative) && !listed.Contains(relative))
            {
                problems.Add($"{relative}: present but not in the manifest.");
            }
        }

        return problems;
    }

    /// <summary>
    /// The one kind of file a bundle may hold without listing it. Finder writes it into any folder it shows, so
    /// it appears by itself in an unpacked bundle. It is exempt by its exact name only, it is never installed,
    /// and nothing loads it.
    /// </summary>
    public static bool IsFinderMetadata(string relativePath) => System.IO.Path.GetFileName(relativePath) == ".DS_Store";

    public static string Hash(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    public static bool IsSafeVersion(string version) =>
        version.Length is > 0 and <= 64
        && version.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_' or '+')
        && version[0] != '.';

    private static bool IsSafeRelativePath(string path) =>
        path.Length > 0
        && !System.IO.Path.IsPathRooted(path)
        && !path.Split('/').Any(segment => segment is "" or "." or "..")
        && !path.Contains('\\', StringComparison.Ordinal);
}

/// <summary>What an installation recorded about itself, so later runs and rollbacks know what was done.</summary>
public sealed record InstallRecord(
    string Version,
    string? PreviousVersion,
    string EngineVersionDirectory,
    string EngineSha256,
    string? AdoptedEngineHome,
    string? AdoptedEngineProgram,
    IReadOnlyList<string> AdoptedEngineArguments,
    string? FormerTcpController,
    DateTimeOffset StagedAt,
    DateTimeOffset? EngineTakenOverAt,
    DateTimeOffset? CutOverAt)
{
    public static InstallRecord? Parse(byte[] json) => JsonSerializer.Deserialize(json, InstallerJsonContext.Default.InstallRecord);

    public byte[] ToJson() => JsonSerializer.SerializeToUtf8Bytes(this, InstallerJsonContext.Default.InstallRecord);
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ReleaseManifest))]
[JsonSerializable(typeof(InstallRecord))]
[JsonSerializable(typeof(Dictionary<string, string>))]
internal sealed partial class InstallerJsonContext : JsonSerializerContext;
