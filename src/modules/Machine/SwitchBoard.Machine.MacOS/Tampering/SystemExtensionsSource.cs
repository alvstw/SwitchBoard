using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal sealed class SystemExtensionsSource(
    IRunningMacOsVersionProvider versionProvider,
    string file = "/Library/SystemExtensions/db.plist")
    : WatchedSetSource(versionProvider, WatchedSet.SystemExtensions, "/Library/SystemExtensions/db.plist")
{
    // macOS 27.2.1 stores the version as a bundleVersion dictionary and the UUID as uniqueID.
    private static readonly string[] Fields = ["state", "version", "bundleVersion", "originPath", "md5", "uuid", "uniqueID"];

    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        var read = WatchedProperties.Read(file);
        if (read.IsFailure)
        {
            return read.Error is SourceReadError { Fault: ReadFault.NotThere } ? UnitResult.Success() : read.Error;
        }

        if (read.Value["extensions"] is not PropertyListArray extensions)
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "The extension database has no extensions array.");
        }

        foreach (var entry in extensions.Items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (entry is not PropertyListDictionary extension
                || extension["identifier"] is not PropertyListText { Value: var identifier }
                || string.IsNullOrWhiteSpace(identifier) || identifier.Contains(':')
                || extension["teamID"] is not (null or PropertyListText))
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "An extension has an invalid identifier or team.");
            }

            var team = (extension["teamID"] as PropertyListText)?.Value;
            if (team?.Contains(':') == true)
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "An extension team contains the identity separator.");
            }

            var identity = string.IsNullOrEmpty(team) ? identifier : $"{team}:{identifier}";
            var fields = WatchedProperties.Select(extension, Fields);
            var added = WatchedProperties.Add(members, identity, fields, DescribeExtension(fields));
            if (added.IsFailure)
            {
                return added;
            }
        }

        return UnitResult.Success();
    }

    private static string? DescribeExtension(IReadOnlyDictionary<string, PropertyListValue> fields)
    {
        var parts = new List<string>(3);
        if (fields.GetValueOrDefault("state") is PropertyListText { Value: var state } && !string.IsNullOrWhiteSpace(state))
        {
            parts.Add(state.Trim());
        }

        var version = fields.GetValueOrDefault("version") is PropertyListText { Value: var direct }
            && !string.IsNullOrWhiteSpace(direct)
            ? direct.Trim()
            : fields.GetValueOrDefault("bundleVersion") is PropertyListDictionary bundle
                ? ReadNonBlankText(bundle, "CFBundleShortVersionString") ?? ReadNonBlankText(bundle, "CFBundleVersion")
                : null;
        if (version is not null)
        {
            parts.Add(version);
        }

        if (fields.GetValueOrDefault("originPath") is PropertyListText { Value: var origin } && !string.IsNullOrWhiteSpace(origin))
        {
            parts.Add(origin.Trim());
        }

        return parts.Count > 0 ? string.Join(" · ", parts) : null;
    }

    private static string? ReadNonBlankText(PropertyListDictionary dictionary, string key) =>
        dictionary[key] is PropertyListText { Value: var text } && !string.IsNullOrWhiteSpace(text)
            ? text.Trim()
            : null;
}
