using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS;

/// <summary>The product version on the booted system volume, read once per provider.</summary>
public sealed class RunningMacOsVersionProvider : IRunningMacOsVersionProvider
{
    internal const string VersionFile = "/System/Library/CoreServices/SystemVersion.plist";

    private readonly Lazy<MacOSVersion?> _version;

    public RunningMacOsVersionProvider()
        : this(new PropertyListFile(new PropertyListReader(PropertyListLimits.Default)))
    {
    }

    internal RunningMacOsVersionProvider(PropertyListFile files) =>
        _version = new Lazy<MacOSVersion?>(() => Read(files));

    public MacOSVersion? ReadCurrentVersion() => _version.Value;

    private static MacOSVersion? Read(PropertyListFile files)
    {
        try
        {
            var read = files.ReadDictionary(VersionFile);
            return read.IsSuccess && read.Value["ProductVersion"] is PropertyListText { Value: var text }
                && MacOSVersion.Create(text).TryGetValue(out var version) ? version : null;
        }
        catch (Exception error) when (SourceReadings.IsReadFailure(error))
        {
            return null;
        }
    }
}
