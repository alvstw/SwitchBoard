using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Machine.MacOS.Tests.Fakes;
using static SwitchBoard.Machine.MacOS.Tests.Posture.ReadingAssert;
using BoundedFile = SwitchBoard.Machine.MacOS.Files.BoundedFile;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// The sharing services against a made-up Mac in a folder of the test's own: launchd's record of overrides, the
/// job files the system ships, and the file that keeps the remote management agent running.
/// </summary>
public sealed class SharingServicesSourceTests : IDisposable
{
    private static readonly Protection[] Jobs = [Protection.RemoteLogin, Protection.ScreenSharing, Protection.FileSharing, Protection.RemoteAppleEvents];

    private readonly TemporaryFolder _folder = new();
    private readonly PropertyListReader _reader = new(PropertyListLimits.Default);
    private readonly SharingPlaces _places;

    public SharingServicesSourceTests()
    {
        _places = new SharingPlaces(
            _folder.File("db/com.apple.xpc.launchd/disabled.plist"),
            _folder.File("LaunchDaemons/ssh.plist"),
            _folder.File("LaunchDaemons/com.apple.screensharing.plist"),
            _folder.File("LaunchDaemons/com.apple.smbd.plist"),
            _folder.File("LaunchDaemons/com.apple.eppc.plist"),
            _folder.File("LaunchAgents/com.apple.RemoteDesktop.plist"),
            _folder.File("Application Support/Apple/Remote Desktop"),
            _folder.File("Application Support/Apple/Remote Desktop/RemoteManagement.launchd"));

        // A Mac as it is shipped: every sharing service disabled in its own job file, nothing overridden but a
        // job or two that have nothing to do with sharing, and no marker for remote management in its folder.
        _folder.Write(_places.Overrides, Fixtures.Overrides(("com.apple.ftpd", true), ("com.example.updater.daemon", false)));
        _folder.Write(_places.RemoteLoginJob, Fixtures.Job(SharingServicesSource.RemoteLoginLabel, disabled: true));
        _folder.Write(_places.ScreenSharingJob, Fixtures.Job(SharingServicesSource.ScreenSharingLabel, disabled: true));
        _folder.Write(_places.FileSharingJob, Fixtures.Job(SharingServicesSource.FileSharingLabel, disabled: true));
        _folder.Write(_places.RemoteAppleEventsJob, Fixtures.Job(SharingServicesSource.RemoteAppleEventsLabel, disabled: true));
        _folder.Write(_places.RemoteManagementJob, Fixtures.AgentKeptAliveBy(SharingServicesSource.RemoteManagementLabel, _places.RemoteManagementMarker));
        Directory.CreateDirectory(_places.RemoteManagementFolder);
    }

    public void Dispose()
    {
        _folder.Dispose();
        Assert.Equal(0, _reader.Outstanding);
    }

    private const string WithoutItsFolder = "The file that keeps its agent running is not there, and that says nothing: the folder it would be in is not as it was when this was verified. ";

    private IReadOnlyList<Reading> Read() => new SharingServicesSource(new PropertyListFile(_reader), _places).Read(At);

    [Fact]
    public void A_Mac_as_it_is_shipped_has_every_sharing_service_off_and_stands_protected_on_each()
    {
        var readings = Read();

        Assert.Equal([Protection.RemoteLogin, Protection.ScreenSharing, Protection.FileSharing, Protection.RemoteAppleEvents, Protection.RemoteManagement], readings.Select(reading => reading.Protection));
        Assert.All(Jobs, job =>
        {
            IsOff(readings.Of(job), "launchd has no override for it, and its own job file says it is disabled.");
            Assert.Equal(_places.Overrides, readings.Of(job).Source);
        });
        IsOff(readings.Of(Protection.RemoteManagement), "The file that keeps its agent running is not there.");
        Assert.Equal(_places.RemoteManagementMarker, readings.Of(Protection.RemoteManagement).Source);
        Assert.All(readings, reading => Assert.Equal(ReadingStanding.Protected, StandsWhenVerified(reading)));
    }

    // SECURITY INVARIANT: on is the exposed way. A service launchd is told to run lets another machine in, and
    // its reading stands exposed, however reassuring the word "On" looks.
    [Theory]
    [InlineData(Protection.RemoteLogin, SharingServicesSource.RemoteLoginLabel)]
    [InlineData(Protection.ScreenSharing, SharingServicesSource.ScreenSharingLabel)]
    [InlineData(Protection.FileSharing, SharingServicesSource.FileSharingLabel)]
    [InlineData(Protection.RemoteAppleEvents, SharingServicesSource.RemoteAppleEventsLabel)]
    public void A_service_that_someone_enabled_is_on_and_stands_exposed_and_the_others_do_not_change(Protection service, string label)
    {
        _folder.Write(_places.Overrides, Fixtures.Overrides(("com.apple.ftpd", true), (label, false)));

        var readings = Read();

        IsOn(readings.Of(service), "launchd is told to run it.");
        Assert.Equal(ReadingStanding.Exposed, readings.Of(service).Standing);
        Assert.All(Jobs.Where(job => job != service), job => Assert.Equal(ReadingState.Off, readings.Of(job).State));
    }

    // The record of overrides is of what is disabled, and launchd goes by it before the job's own file: a job
    // someone disabled is off whatever its file says, and the file is not even needed.
    [Fact]
    public void A_service_that_someone_disabled_is_off_whatever_its_own_job_file_says()
    {
        _folder.Write(_places.Overrides, Fixtures.Overrides((SharingServicesSource.RemoteLoginLabel, true), (SharingServicesSource.FileSharingLabel, true)));
        _folder.Write(_places.RemoteLoginJob, Fixtures.Job(SharingServicesSource.RemoteLoginLabel, disabled: false));
        File.Delete(_places.FileSharingJob);

        var readings = Read();

        IsOff(readings.Of(Protection.RemoteLogin), "launchd is told not to run it.");
        IsOff(readings.Of(Protection.FileSharing), "launchd is told not to run it.");
    }

    // A job file that does not say "disabled" is a job launchd runs.
    [Theory]
    [InlineData(null)]
    [InlineData(false)]
    public void A_service_with_no_override_whose_job_file_does_not_disable_it_is_on(bool? disabled)
    {
        _folder.Write(_places.ScreenSharingJob, Fixtures.Job(SharingServicesSource.ScreenSharingLabel, disabled));

        var reading = Read().Of(Protection.ScreenSharing);

        IsOn(reading, "launchd has no override for it, and its own job file does not disable it.");
        Assert.Equal(ReadingStanding.Exposed, reading.Standing);
    }

    // The job file is believed only while it is that job's. A file of another job at that path says nothing
    // about this one, and one that is not there says nothing at all.
    [Fact]
    public void A_job_file_that_is_another_jobs_or_is_not_there_leaves_the_service_not_read()
    {
        _folder.Write(_places.RemoteLoginJob, Fixtures.Job("com.example.not-sshd", disabled: true));
        File.Delete(_places.FileSharingJob);
        File.Delete(_places.RemoteAppleEventsJob);
        File.CreateSymbolicLink(_places.RemoteAppleEventsJob, _places.ScreenSharingJob);

        var readings = Read();

        IsNotRead(readings.Of(Protection.RemoteLogin), NotReadReason.NotUnderstood, "launchd has no override for it, and the job file there is not this service's.");
        IsNotRead(readings.Of(Protection.FileSharing), NotReadReason.NotThere, "launchd has no override for it, and its own job file was not read. It is not there.");
        IsNotRead(readings.Of(Protection.RemoteAppleEvents), NotReadReason.NotUnderstood, "launchd has no override for it, and its own job file was not read. It is a link, or is reached through one, and links are not followed.");
        IsOff(readings.Of(Protection.ScreenSharing), "launchd has no override for it, and its own job file says it is disabled.");
    }

    [Fact]
    public void An_override_or_a_job_file_that_states_something_other_than_a_boolean_is_not_read()
    {
        _folder.Write(_places.Overrides, "<plist version=\"1.0\"><dict><key>com.openssh.sshd</key><string>false</string><key>com.apple.smbd</key><integer>0</integer></dict></plist>");
        _folder.Write(_places.ScreenSharingJob, "<plist version=\"1.0\"><dict><key>Label</key><string>com.apple.screensharing</string><key>Disabled</key><string>true</string></dict></plist>");

        var readings = Read();

        IsNotRead(readings.Of(Protection.RemoteLogin), NotReadReason.NotUnderstood, "The file states com.openssh.sshd, and not as a boolean, which is what it was when this was verified.");
        IsNotRead(readings.Of(Protection.FileSharing), NotReadReason.NotUnderstood);
        IsNotRead(readings.Of(Protection.ScreenSharing), NotReadReason.NotUnderstood, "The file states Disabled, and not as a boolean, which is what it was when this was verified.");
        IsOff(readings.Of(Protection.RemoteAppleEvents), "launchd has no override for it, and its own job file says it is disabled.");
    }

    // SECURITY INVARIANT: a record of overrides that cannot be read says nothing. No service is "off" because
    // no override was found in a file that was never opened; remote management, which is read elsewhere, still is.
    [Fact]
    public void A_record_of_overrides_that_cannot_be_read_leaves_the_four_jobs_not_read()
    {
        File.Delete(_places.Overrides);
        var missing = Read();

        var real = _folder.Write("real-overrides.plist", Fixtures.Overrides((SharingServicesSource.RemoteLoginLabel, true)));
        File.CreateSymbolicLink(_places.Overrides, real);
        var linked = Read();

        File.Delete(_places.Overrides);
        _folder.Write(_places.Overrides, "<plist version=\"1.0\"><array><string>com.openssh.sshd</string></array></plist>");
        var notADictionary = Read();

        Assert.All(Jobs, job =>
        {
            IsNotRead(missing.Of(job), NotReadReason.NotThere, "It is not there.");
            IsNotRead(linked.Of(job), NotReadReason.NotUnderstood, "It is a link, or is reached through one, and links are not followed.");
            IsNotRead(notADictionary.Of(job), NotReadReason.NotUnderstood, "It is a property list, and not the dictionary it was when this was verified.");
        });
        Assert.All(new[] { missing, linked, notADictionary }, readings => Assert.Equal(ReadingState.Off, readings.Of(Protection.RemoteManagement).State));
    }

    // ---- remote management --------------------------------------------------------------------------------------

    [Fact]
    public void Remote_management_is_on_and_stands_exposed_while_the_file_that_keeps_its_agent_running_is_there()
    {
        File.WriteAllText(_places.RemoteManagementMarker, "enabled");

        var reading = Read().Of(Protection.RemoteManagement);

        IsOn(reading, "The file that keeps its agent running is there.");
        Assert.Equal(ReadingStanding.Exposed, reading.Standing);
    }

    // Only whether it is there is asked. Whatever it holds, however much of it, the agent runs.
    // Larger than is read, or no regular file, it is there all the same, and launchd goes by that: on, which
    // is the exposed way. What cannot be opened at all is another matter, and is not read.
    [Fact]
    public void What_the_file_holds_does_not_matter_only_that_it_is_there()
    {
        File.WriteAllBytes(_places.RemoteManagementMarker, new byte[100_000]);
        var tooLarge = Read().Of(Protection.RemoteManagement);

        File.Delete(_places.RemoteManagementMarker);
        Directory.CreateDirectory(_places.RemoteManagementMarker);
        var notAFile = Read().Of(Protection.RemoteManagement);

        Directory.Delete(_places.RemoteManagementMarker);
        File.WriteAllBytes(_places.RemoteManagementMarker, []);
        var empty = Read().Of(Protection.RemoteManagement);

        Assert.All(new[] { tooLarge, notAFile, empty }, reading =>
        {
            IsOn(reading, "The file that keeps its agent running is there.");
            Assert.Equal(ReadingStanding.Exposed, reading.Standing);
        });
    }

    [Fact]
    public void A_file_that_is_there_and_is_refused_leaves_remote_management_not_read()
    {
        File.WriteAllText(_places.RemoteManagementMarker, "enabled");
        File.SetUnixFileMode(_places.RemoteManagementMarker, UnixFileMode.None);

        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.Refused, "macOS refused to open it for the account SwitchBoard runs as.");
    }

    // The marker is believed only while the agent's own job file names it. When macOS moves the switch, the
    // answer is "not read" and not a wrong "off".
    [Fact]
    public void An_agent_whose_job_file_no_longer_names_that_file_is_not_read_whether_the_file_is_there_or_not()
    {
        const string moved = "Its agent's job file no longer says the agent runs for as long as that one file is there.";

        _folder.Write(_places.RemoteManagementJob, Fixtures.AgentKeptAliveBy(SharingServicesSource.RemoteManagementLabel, "/Library/Somewhere/Else.launchd"));
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);

        File.WriteAllText(_places.RemoteManagementMarker, "enabled");
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);

        _folder.Write(_places.RemoteManagementJob, Fixtures.AgentKeptAliveBy(SharingServicesSource.RemoteManagementLabel, _places.RemoteManagementMarker, "/Library/Somewhere/Else.launchd"));
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);

        _folder.Write(_places.RemoteManagementJob, Fixtures.AgentKeptAliveBy("com.example.another.agent", _places.RemoteManagementMarker));
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);

        _folder.Write(_places.RemoteManagementJob, Fixtures.Job(SharingServicesSource.RemoteManagementLabel, disabled: null));
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);

        _folder.Write(_places.RemoteManagementJob, Fixtures.AgentKeptAliveBy(SharingServicesSource.RemoteManagementLabel, _places.RemoteManagementMarker).Replace("<true/>", "<false/>", StringComparison.Ordinal));
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, moved);
    }

    [Fact]
    public void An_agent_whose_job_file_is_not_there_or_a_marker_that_is_a_link_leaves_remote_management_not_read()
    {
        File.CreateSymbolicLink(_places.RemoteManagementMarker, _places.Overrides);
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, "It is a link, or is reached through one, and links are not followed.");

        File.Delete(_places.RemoteManagementJob);
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotThere, "Its agent's job file was not read. It is not there.");

        // The four jobs are read from elsewhere, and still are.
        Assert.All(Jobs, job => Assert.Equal(ReadingState.Off, Read().Of(job).State));
    }

    // SECURITY INVARIANT: a file that is not there means "off" only where it would be if it were there. With no
    // folder for it, this is not the layout that was verified, and what is missing says nothing: not read, and
    // never off.
    [Fact]
    public void Remote_management_is_not_read_when_the_folder_its_file_would_be_in_is_not_there()
    {
        Directory.Delete(_places.RemoteManagementFolder);

        var reading = Read().Of(Protection.RemoteManagement);

        IsNotRead(reading, NotReadReason.NotThere, WithoutItsFolder + "It is not there.");
        Assert.Equal(ReadingStanding.NotRead, reading.Standing);

        // And not when the folder above that one is missing as well.
        Directory.Delete(Path.GetDirectoryName(_places.RemoteManagementFolder)!);
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotThere, WithoutItsFolder + "It is not there.");

        // The four jobs are read from elsewhere, and still are.
        Assert.All(Jobs, job => Assert.Equal(ReadingState.Off, Read().Of(job).State));
    }

    // A folder is held to what a file is held to: never through a link, and only when it is a folder. A link to
    // a real folder with no marker in it is not "off".
    [Fact]
    public void Remote_management_is_not_read_when_what_is_there_in_place_of_that_folder_is_a_link_or_a_file_or_is_refused()
    {
        var elsewhere = _folder.File("elsewhere");
        Directory.CreateDirectory(elsewhere);
        Directory.Delete(_places.RemoteManagementFolder);
        Directory.CreateSymbolicLink(_places.RemoteManagementFolder, elsewhere);
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, "It is a link, or is reached through one, and links are not followed.");

        File.Delete(_places.RemoteManagementFolder);
        File.WriteAllText(_places.RemoteManagementFolder, "a file where the folder was");
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.NotUnderstood, WithoutItsFolder + "It is not a folder.");

        File.Delete(_places.RemoteManagementFolder);
        Directory.CreateDirectory(_places.RemoteManagementFolder);
        File.SetUnixFileMode(_places.RemoteManagementFolder, UnixFileMode.None);
        IsNotRead(Read().Of(Protection.RemoteManagement), NotReadReason.Refused, "macOS refused to open it for the account SwitchBoard runs as.");
    }

    // The folder and the file are written out side by side, and have to be one place.
    [Fact]
    public void A_file_that_is_not_in_the_folder_named_for_it_is_refused_when_the_source_is_made()
    {
        var apart = _places with { RemoteManagementFolder = _folder.File("Application Support/Apple") };

        Assert.Throws<ArgumentException>(() => new SharingServicesSource(new PropertyListFile(_reader), apart));
    }

    // SECURITY INVARIANT: on a version of macOS nobody verified, a call a file is read by may be gone, or the
    // library that parses it. Every sharing service is then not read, with the reason: none of them is "off"
    // because nothing could be opened, and no exception reaches whoever asked.
    [Fact]
    public void A_macOS_that_does_not_have_a_call_a_file_is_read_by_leaves_every_sharing_service_not_read()
    {
        const string said = "This version of macOS does not have a call, or the library of one, that it is read by.";
        var notThere = new Exception[] { new EntryPointNotFoundException("open"), new DllNotFoundException("/usr/lib/libSystem.B.dylib") };

        Assert.All(notThere, missing =>
        {
            var withoutTheCallThatOpens = new PropertyListFile(PropertyListLimits.Default, (_, _) => throw missing, bytes => _reader.Read(bytes));
            var withoutTheLibraryThatParses = new PropertyListFile(PropertyListLimits.Default, BoundedFile.Read, _ => throw missing);

            Assert.All(new[] { withoutTheCallThatOpens, withoutTheLibraryThatParses }, files =>
            {
                var readings = new SharingServicesSource(files, _places).Read(At);

                Assert.Equal(5, readings.Count);
                Assert.All(readings, reading => IsNotRead(reading, NotReadReason.NotThere, said));
            });
        });
    }

    // ---- what it says of itself, and the real files -----------------------------------------------------------

    [Fact]
    public void The_real_files_are_named_in_full_by_their_real_directories()
    {
        Assert.Equal(
            new SharingPlaces(
                "/private/var/db/com.apple.xpc.launchd/disabled.plist",
                "/System/Library/LaunchDaemons/ssh.plist",
                "/System/Library/LaunchDaemons/com.apple.screensharing.plist",
                "/System/Library/LaunchDaemons/com.apple.smbd.plist",
                "/System/Library/LaunchDaemons/com.apple.eppc.plist",
                "/System/Library/LaunchAgents/com.apple.RemoteDesktop.plist",
                "/Library/Application Support/Apple/Remote Desktop",
                "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"),
            SharingPlaces.OfThisMac);
        Assert.Equal(
            ("com.openssh.sshd", "com.apple.screensharing", "com.apple.smbd", "com.apple.AEServer", "com.apple.RemoteDesktop.agent"),
            (SharingServicesSource.RemoteLoginLabel, SharingServicesSource.ScreenSharingLabel, SharingServicesSource.FileSharingLabel, SharingServicesSource.RemoteAppleEventsLabel, SharingServicesSource.RemoteManagementLabel));
    }

    // The real files, on the Mac the tests run on, asked as the module asks them: against its deadline, and
    // verified only on a version of macOS the source is verified on. Whatever this Mac says, the source answers
    // with readings of a kind its protections can have, and does not throw.
    [Fact]
    public async Task The_real_files_are_answered_for_on_this_Mac()
    {
        var source = new SharingServicesSource(new PropertyListFile(_reader), SharingPlaces.OfThisMac);

        var readings = await RealSources.AskAsync(source);

        Assert.Equal(5, readings.Count);
        Assert.Equal("macOS 27.0.1", source.VerifiedOn.ToString());
    }
}
