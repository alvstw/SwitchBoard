using System.Text.Json;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Release;

/// <summary>Where the release being installed comes from.</summary>
public interface IReleaseSource
{
    /// <summary>What to call it when talking to the operator.</summary>
    string Description { get; }

    /// <summary>The list of what the release holds, or null when it has none.</summary>
    ReleaseManifest? Manifest { get; }

    /// <summary>Every way in which the release is not exactly what its manifest says. Empty means it is.</summary>
    IReadOnlyList<string> Verify();

    byte[] Read(string relativePath);
}

/// <summary>
/// A release as it ships: a folder with the installer, the daemon, the command, the web gateway, and the dashboard
/// each in a directory of its own, and a manifest of every file. The installer installs from the folder it is in.
/// </summary>
public sealed class DirectoryReleaseSource(ISystem system, string directory) : IReleaseSource
{
    private ReleaseManifest? _manifest;
    private bool _looked;
    private bool _unreadable;

    public string Description => directory;

    public ReleaseManifest? Manifest
    {
        get
        {
            Look();
            return _manifest;
        }
    }

    private string ManifestPath => Path.Combine(directory, ReleaseManifest.FileName);

    public IReadOnlyList<string> Verify()
    {
        Look();
        return _unreadable
            ? [$"{ReleaseManifest.FileName} cannot be read as a manifest."]
            : _manifest?.Verify(system, directory) ?? [$"No {ReleaseManifest.FileName}."];
    }

    // A manifest that is damaged, or is some other file under that name, is a folder the installer refuses, in
    // words, like any other that does not match. What the parser has to say about it is not passed on: it is
    // text about bytes nobody vouches for.
    private void Look()
    {
        if (_looked)
        {
            return;
        }

        _looked = true;
        if (!system.SourceExists(ManifestPath))
        {
            return;
        }

        try
        {
            _manifest = ReleaseManifest.Parse(system.ReadSourceFile(ManifestPath)) is { Version: not null, Files: not null } read ? read : null;
            _unreadable = _manifest is null;
        }
        catch (Exception failure) when (failure is JsonException or InvalidDataException)
        {
            _unreadable = true;
        }
    }

    public byte[] Read(string relativePath) => system.ReadSourceFile(Path.Combine(directory, relativePath));
}
