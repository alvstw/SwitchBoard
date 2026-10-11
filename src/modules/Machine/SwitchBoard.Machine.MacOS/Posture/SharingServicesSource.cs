using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Files;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// The files the sharing services are read from, each written out in full with the real names of its
/// directories. A test puts its own in their place.
/// </summary>
/// <param name="Overrides">launchd's record of which jobs someone has enabled or disabled.</param>
/// <param name="RemoteLoginJob">The job file of the SSH server.</param>
/// <param name="ScreenSharingJob">The job file of the screen sharing server.</param>
/// <param name="FileSharingJob">The job file of the file sharing server.</param>
/// <param name="RemoteAppleEventsJob">The job file of the server for remote Apple events.</param>
/// <param name="RemoteManagementJob">The job file of the remote management agent.</param>
/// <param name="RemoteManagementFolder">The folder the file below is in when it is there. That the file is not there says "off" only while this folder is.</param>
/// <param name="RemoteManagementMarker">The file whose presence keeps that agent running.</param>
internal sealed record SharingPlaces(
    string Overrides,
    string RemoteLoginJob,
    string ScreenSharingJob,
    string FileSharingJob,
    string RemoteAppleEventsJob,
    string RemoteManagementJob,
    string RemoteManagementFolder,
    string RemoteManagementMarker)
{
    public static SharingPlaces OfThisMac { get; } = new(
        "/private/var/db/com.apple.xpc.launchd/disabled.plist",
        "/System/Library/LaunchDaemons/ssh.plist",
        "/System/Library/LaunchDaemons/com.apple.screensharing.plist",
        "/System/Library/LaunchDaemons/com.apple.smbd.plist",
        "/System/Library/LaunchDaemons/com.apple.eppc.plist",
        "/System/Library/LaunchAgents/com.apple.RemoteDesktop.plist",
        "/Library/Application Support/Apple/Remote Desktop",
        "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd");
}

/// <summary>
/// The sharing services: whether launchd is to run each of the servers that let another machine in. For every
/// one of them, on is the exposed way.
/// </summary>
/// <remarks>
/// <para>
/// Four of them are jobs launchd runs or does not run. Whether it does is in two places, and launchd goes by
/// the first that speaks: its record of overrides, which holds a job once someone has enabled or disabled it,
/// and otherwise the job's own file, which says whether the job is disabled as it is shipped. A Mac on which a
/// service was never touched has no override for it, so reading the overrides alone would leave it not read.
/// The job file is on the system volume, and is checked to be that job's before it is believed.
/// </para>
/// <para>
/// Remote Management is not a job launchd enables. Its agent is kept running for as long as one file exists,
/// and the agent's own job file says which. That job file is read each time and held to naming the file this
/// looks for: when macOS moves the switch, the answer is "not read" and not a wrong "off". The same holds for
/// the folder the file would be in: that the file is not there means "off" only while its folder is.
/// </para>
/// <para>
/// What a reading here says is what launchd is told, and not what is listening. A job that was loaded past its
/// override, or a server someone started by hand, is not seen: such a service reads off while it runs. Nothing
/// here asks what is listening on this Mac.
/// </para>
/// <para>
/// Verified on macOS 27.0.1, as a standard account in a login session: every file is there and is read through
/// no link; the overrides are a dictionary of booleans; each job file states its label and that it is disabled;
/// the agent's job file names the marker, which is not there. No service was switched on to see the other
/// state: that an override of "false" means launchd runs the job, and that the marker's presence runs the
/// agent, are launchd's documented behaviour and were not seen.
/// </para>
/// </remarks>
internal sealed class SharingServicesSource : IProtectionSource
{
    internal const string RemoteLoginLabel = "com.openssh.sshd";
    internal const string ScreenSharingLabel = "com.apple.screensharing";
    internal const string FileSharingLabel = "com.apple.smbd";
    internal const string RemoteAppleEventsLabel = "com.apple.AEServer";
    internal const string RemoteManagementLabel = "com.apple.RemoteDesktop.agent";

    /// <summary>The marker says nothing that is read. It is opened only to see that it is there, and this is the most of it that would be.</summary>
    private const int MostOfTheMarker = 4096;

    private readonly PropertyListFile _files;
    private readonly SharingPlaces _places;
    private readonly (SourcedProtection Protection, string Label, string Job)[] _jobs;
    private readonly SourcedProtection _remoteManagement;

    public SharingServicesSource(PropertyListFile files, SharingPlaces places)
    {
        // The folder is written out beside the file, and the two have to be one place. That they are not is a
        // mistake in how the program is put together, and is said before anything is read.
        if (Path.GetDirectoryName(places.RemoteManagementMarker) != places.RemoteManagementFolder)
        {
            throw new ArgumentException("The file that keeps the remote management agent running is not in the folder that is named for it.", nameof(places));
        }

        _files = files;
        _places = places;
        _jobs =
        [
            (new SourcedProtection(Protection.RemoteLogin, places.Overrides), RemoteLoginLabel, places.RemoteLoginJob),
            (new SourcedProtection(Protection.ScreenSharing, places.Overrides), ScreenSharingLabel, places.ScreenSharingJob),
            (new SourcedProtection(Protection.FileSharing, places.Overrides), FileSharingLabel, places.FileSharingJob),
            (new SourcedProtection(Protection.RemoteAppleEvents, places.Overrides), RemoteAppleEventsLabel, places.RemoteAppleEventsJob),
        ];
        _remoteManagement = new SourcedProtection(Protection.RemoteManagement, places.RemoteManagementMarker);
        Answers = [.. _jobs.Select(job => job.Protection), _remoteManagement];
    }

    public string Name => "the sharing services";

    public IReadOnlyList<SourcedProtection> Answers { get; }

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public IReadOnlyList<Reading> Read(DateTimeOffset at) => SourceReadings.WhereItsCallsAre(Answers, at, () => Told(at));

    private IReadOnlyList<Reading> Told(DateTimeOffset at)
    {
        var read = _files.ReadDictionary(_places.Overrides);
        if (read.IsFailure)
        {
            return [.. read.Error.NotRead(_jobs.Select(job => job.Protection), at), RemoteManagement(at)];
        }

        var overrides = read.Value;
        return [.. _jobs.Select(job => Job(overrides, job.Protection, job.Label, job.Job, at)), RemoteManagement(at)];
    }

    private Reading Job(PropertyListDictionary overrides, SourcedProtection service, string label, string jobFile, DateTimeOffset at)
    {
        switch (overrides[label])
        {
            // The record is of what is disabled: true is "do not run it".
            case PropertyListBoolean { Value: var disabled }:
                return Reading.Switched(service.Protection, on: !disabled, service.Source, at, disabled ? "launchd is told not to run it." : "launchd is told to run it.");
            case not null:
                return SourceReadings.NotOfItsKind(label, "a boolean").NotRead(service, at);
        }

        var job = _files.ReadDictionary(jobFile);
        if (job.IsFailure)
        {
            return new SourceReadError(job.Error.Fault, $"launchd has no override for it, and its own job file was not read. {job.Error.Message}").NotRead(service, at);
        }

        if (job.Value["Label"] is not PropertyListText { Value: var found } || found != label)
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "launchd has no override for it, and the job file there is not this service's.").NotRead(service, at);
        }

        // A job file that does not say "disabled" is a job launchd runs.
        return job.Value["Disabled"] switch
        {
            PropertyListBoolean { Value: true } => Reading.Switched(service.Protection, on: false, service.Source, at, "launchd has no override for it, and its own job file says it is disabled."),
            null or PropertyListBoolean => Reading.Switched(service.Protection, on: true, service.Source, at, "launchd has no override for it, and its own job file does not disable it."),
            _ => SourceReadings.NotOfItsKind("Disabled", "a boolean").NotRead(service, at),
        };
    }

    private Reading RemoteManagement(DateTimeOffset at)
    {
        var job = _files.ReadDictionary(_places.RemoteManagementJob);
        if (job.IsFailure)
        {
            return new SourceReadError(job.Error.Fault, $"Its agent's job file was not read. {job.Error.Message}").NotRead(_remoteManagement, at);
        }

        // The marker is believed only while the agent's own job file names it as what keeps the agent running.
        var keptBy = job.Value["KeepAlive"]?["PathState"];
        if (job.Value["Label"] is not PropertyListText { Value: RemoteManagementLabel }
            || keptBy is not PropertyListDictionary { Entries.Count: 1 }
            || keptBy[_places.RemoteManagementMarker] is not PropertyListBoolean { Value: true })
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "Its agent's job file no longer says the agent runs for as long as that one file is there.").NotRead(_remoteManagement, at);
        }

        // Only whether it is there is asked. Nothing it holds is used.
        var marker = BoundedFile.Read(_places.RemoteManagementMarker, MostOfTheMarker);
        if (marker.IsSuccess)
        {
            return Reading.Switched(Protection.RemoteManagement, on: true, _remoteManagement.Source, at, "The file that keeps its agent running is there.");
        }

        return marker.Error.Fault switch
        {
            ReadFault.NotThere => WithoutItsFile(at),
            ReadFault.TooLarge or ReadFault.NotAFile => Reading.Switched(Protection.RemoteManagement, on: true, _remoteManagement.Source, at, "The file that keeps its agent running is there."),
            _ => marker.Error.NotRead(_remoteManagement, at),
        };
    }

    // SECURITY INVARIANT: that the file is not there means "off" only where it would be if it were there. A
    // folder that is missing, is a link, is refused, or is no folder is not the layout this was verified on,
    // and the file's absence then says nothing: the reading is not read, with the reason, and never off.
    private Reading WithoutItsFile(DateTimeOffset at)
    {
        var folder = BoundedFile.IsAFolder(_places.RemoteManagementFolder);
        return folder.IsSuccess
            ? Reading.Switched(Protection.RemoteManagement, on: false, _remoteManagement.Source, at, "The file that keeps its agent running is not there.")
            : new SourceReadError(folder.Error.Fault, $"The file that keeps its agent running is not there, and that says nothing: the folder it would be in is not as it was when this was verified. {folder.Error.Message}").NotRead(_remoteManagement, at);
    }
}
