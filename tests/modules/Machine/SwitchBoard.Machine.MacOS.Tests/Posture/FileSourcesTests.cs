using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Machine.MacOS.Tests.Fakes;
using static SwitchBoard.Machine.MacOS.Tests.Fakes.BinaryPropertyList;
using static SwitchBoard.Machine.MacOS.Tests.Posture.ReadingAssert;
using BoundedFile = SwitchBoard.Machine.MacOS.Files.BoundedFile;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>
/// The sources that read a property list of this Mac's, against fixture files in a folder of the test's own:
/// the malware data's versions, the automatic update switches, and the login window's preferences.
/// </summary>
public sealed class FileSourcesTests : IDisposable
{
    private readonly TemporaryFolder _folder = new();
    private readonly PropertyListReader _reader = new(PropertyListLimits.Default);
    private readonly PropertyListFile _files;

    public FileSourcesTests() => _files = new PropertyListFile(_reader);

    public void Dispose()
    {
        _folder.Dispose();
        Assert.Equal(0, _reader.Outstanding);
    }

    // ---- the malware data's versions ----------------------------------------------------------------------------

    private MalwareDataSource Malware(string? definitions, string? remover) => new(
        _files,
        definitions is null ? _folder.File("no-definitions/Info.plist") : _folder.Write("XProtect.bundle/Contents/Info.plist", definitions),
        remover is null ? _folder.File("no-remover/Info.plist") : _folder.Write("XProtect.app/Contents/Info.plist", remover));

    // A version is not on or off, and is not made to be one: the reading holds the version and is not judged.
    [Fact]
    public void Each_bundle_is_read_for_the_version_it_states_and_a_version_is_neither_on_nor_off()
    {
        var source = Malware(Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, "5300"), Fixtures.BundleInfo(MalwareDataSource.RemoverIdentifier, "151"));

        var readings = source.Read(At);

        var definitions = readings.Of(Protection.MalwareDefinitions);
        Assert.Equal(ReadingState.Version, definitions.State);
        Assert.Equal("5300", definitions.Version!.Value);
        Assert.Equal(ReadingStanding.NotJudged, definitions.Standing);
        Assert.Equal("The version its bundle states.", definitions.Detail);
        Assert.Equal(_folder.File("XProtect.bundle/Contents/Info.plist"), definitions.Source);
        Assert.Equal("151", readings.Of(Protection.MalwareRemover).Version!.Value);
        Assert.Equal(_folder.File("XProtect.app/Contents/Info.plist"), readings.Of(Protection.MalwareRemover).Source);
        Assert.Equal(2, readings.Count);
    }

    [Fact]
    public void A_bundle_whose_file_is_in_the_binary_format_is_read_the_same()
    {
        var binary = Write(new Dict(
            (new Text("CFBundleIdentifier"), new Text(MalwareDataSource.DefinitionsIdentifier)),
            (new Text("CFBundleShortVersionString"), new Text("5301")),
            (new Text("CFBundleVersion"), new Text("1"))));
        var source = new MalwareDataSource(_files, _folder.Write("binary/Info.plist", binary), _folder.File("nothing/Info.plist"));

        Assert.Equal("5301", source.Read(At).Of(Protection.MalwareDefinitions).Version!.Value);
    }

    // One bundle that cannot be read does not take the other with it.
    [Fact]
    public void A_bundle_that_is_not_there_is_not_read_and_the_other_is()
    {
        var readings = Malware(definitions: null, Fixtures.BundleInfo(MalwareDataSource.RemoverIdentifier, "151")).Read(At);

        IsNotRead(readings.Of(Protection.MalwareDefinitions), NotReadReason.NotThere, "It is not there.");
        Assert.Equal(_folder.File("no-definitions/Info.plist"), readings.Of(Protection.MalwareDefinitions).Source);
        Assert.Equal(ReadingState.Version, readings.Of(Protection.MalwareRemover).State);
    }

    // What the file says is input. A version is a version only when it is written as one, and nothing else of
    // what the file holds is ever shown.
    [Theory]
    [InlineData("5300; rm -rf /")]
    [InlineData("")]
    [InlineData("5300\u001b[31m")]
    [InlineData("a version that is far too long to be the version of anything at all")]
    public void A_version_that_is_not_written_as_one_is_not_read(string version)
    {
        var reading = Malware(Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, System.Security.SecurityElement.Escape(version)), remover: null).Read(At).Of(Protection.MalwareDefinitions);

        IsNotRead(reading, NotReadReason.NotUnderstood, "The file states CFBundleShortVersionString, and what it states is not written as a version.");
        Assert.Null(reading.Version);
    }

    [Fact]
    public void A_bundle_that_states_no_version_or_one_of_another_kind_is_not_read()
    {
        var none = Malware(Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, version: null), remover: null).Read(At).Of(Protection.MalwareDefinitions);
        var number = Write(new Dict(
            (new Text("CFBundleIdentifier"), new Text(MalwareDataSource.RemoverIdentifier)),
            (new Text("CFBundleShortVersionString"), new Integer(151))));
        var asNumber = new MalwareDataSource(_files, _folder.File("nothing/Info.plist"), _folder.Write("number/Info.plist", number)).Read(At).Of(Protection.MalwareRemover);

        IsNotRead(none, NotReadReason.NotThere, "The file does not state CFBundleShortVersionString. What macOS then does is its own default, which is not read here.");
        IsNotRead(asNumber, NotReadReason.NotUnderstood, "The file states CFBundleShortVersionString, and not as text, which is what it was when this was verified.");
    }

    // The file is the one that was verified only while it says whose it is.
    [Theory]
    [InlineData("com.example.SomethingElse")]
    [InlineData("com.apple.XProtectFramework.XProtect")]
    [InlineData("com.apple.xprotect")]
    public void A_bundle_of_another_name_at_that_path_is_not_read(string identifier)
    {
        var reading = Malware(Fixtures.BundleInfo(identifier, "5300"), remover: null).Read(At).Of(Protection.MalwareDefinitions);

        IsNotRead(reading, NotReadReason.NotUnderstood, "The bundle there is not the one this was verified against: it states another identifier, or none.");
    }

    // SECURITY INVARIANT: a file is read with a size limit and never through a link, and what is not a
    // property list is not guessed at. Each leaves the version not read.
    [Fact]
    public void A_file_that_is_a_link_or_too_large_or_no_property_list_leaves_the_version_not_read()
    {
        var real = _folder.Write("real/Info.plist", Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, "5300"));
        var link = _folder.File("link.plist");
        File.CreateSymbolicLink(link, real);
        var large = _folder.Write("large/Info.plist", Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, "5300") + new string(' ', PropertyListLimits.Default.MostBytes));
        var words = _folder.Write("words/Info.plist", "<html><body>com.apple.XProtect 5300</body></html>");
        var oldStyle = _folder.Write("old-style/Info.plist", "{ CFBundleIdentifier = \"com.apple.XProtect\"; CFBundleShortVersionString = 5300; }");
        var missing = _folder.File("nothing/Info.plist");

        IsNotRead(new MalwareDataSource(_files, link, missing).Read(At).Of(Protection.MalwareDefinitions), NotReadReason.NotUnderstood, "It is a link, or is reached through one, and links are not followed.");
        IsNotRead(new MalwareDataSource(_files, large, missing).Read(At).Of(Protection.MalwareDefinitions), NotReadReason.NotUnderstood, "It is larger than the 1048576 bytes that are read.");
        IsNotRead(new MalwareDataSource(_files, words, missing).Read(At).Of(Protection.MalwareDefinitions), NotReadReason.NotUnderstood, "It is not a property list.");
        IsNotRead(new MalwareDataSource(_files, oldStyle, missing).Read(At).Of(Protection.MalwareDefinitions), NotReadReason.NotUnderstood, "It is a property list in the old text format, which is not read.");
        Assert.Equal("5300", new MalwareDataSource(_files, real, missing).Read(At).Of(Protection.MalwareDefinitions).Version!.Value);
    }

    // ---- the automatic update switches ------------------------------------------------------------------------

    private static readonly Protection[] UpdateSwitches =
    [
        Protection.AutomaticUpdateCheck, Protection.AutomaticUpdateDownload, Protection.AutomaticSystemUpdates,
        Protection.AutomaticConfigurationData, Protection.AutomaticCriticalUpdates,
    ];

    private AutomaticUpdatesSource Updates(byte[] file) => new(_files, _folder.Write("com.apple.SoftwareUpdate.plist", file));

    private AutomaticUpdatesSource Updates(params (string Key, Node Value)[] entries) =>
        Updates(Write(new Dict([.. entries.Select(entry => ((Node)new Text(entry.Key), entry.Value))])));

    [Fact]
    public void Each_switch_is_what_the_file_states_for_its_key()
    {
        var readings = Updates(Fixtures.SoftwareUpdateBinary).Read(At);

        IsOn(readings.Of(Protection.AutomaticUpdateCheck), "AutomaticCheckEnabled is true in the file.");
        IsOn(readings.Of(Protection.AutomaticUpdateDownload), "AutomaticDownload is true in the file.");
        IsOff(readings.Of(Protection.AutomaticSystemUpdates), "AutomaticallyInstallMacOSUpdates is false in the file.");
        IsOn(readings.Of(Protection.AutomaticConfigurationData), "ConfigDataInstall is true in the file.");
        IsOn(readings.Of(Protection.AutomaticCriticalUpdates), "CriticalUpdateInstall is true in the file.");
        Assert.Equal(ReadingStanding.Exposed, readings.Of(Protection.AutomaticSystemUpdates).Standing);
        Assert.Equal(UpdateSwitches, readings.Select(reading => reading.Protection));
        Assert.All(readings, reading => Assert.Equal(_folder.File("com.apple.SoftwareUpdate.plist"), reading.Source));
    }

    // SECURITY INVARIANT: a key the file does not state is not read as either way. A default nobody read is not
    // taken for a setting.
    [Fact]
    public void A_switch_the_file_does_not_state_is_not_read_and_the_others_are()
    {
        var readings = Updates(("AutomaticDownload", new Bool(false)), ("CriticalUpdateInstall", new Bool(true)), ("LastResultCode", new Integer(2))).Read(At);

        IsNotRead(readings.Of(Protection.AutomaticUpdateCheck), NotReadReason.NotThere, "The file does not state AutomaticCheckEnabled. What macOS then does is its own default, which is not read here.");
        IsOff(readings.Of(Protection.AutomaticUpdateDownload), "AutomaticDownload is false in the file.");
        IsNotRead(readings.Of(Protection.AutomaticSystemUpdates), NotReadReason.NotThere);
        IsNotRead(readings.Of(Protection.AutomaticConfigurationData), NotReadReason.NotThere);
        IsOn(readings.Of(Protection.AutomaticCriticalUpdates), "CriticalUpdateInstall is true in the file.");
    }

    // A value of another kind is not what the key held when this was verified. It is not read as "on" because
    // it is 1, or because it says "true".
    [Fact]
    public void A_switch_stated_as_something_other_than_a_boolean_is_not_read()
    {
        var readings = Updates(
            ("AutomaticCheckEnabled", new Integer(1)),
            ("AutomaticDownload", new Text("true")),
            ("AutomaticallyInstallMacOSUpdates", new Integer(0)),
            ("ConfigDataInstall", new List(new Bool(true))),
            ("CriticalUpdateInstall", new Real(1.0))).Read(At);

        Assert.All(readings, reading => IsNotRead(reading, NotReadReason.NotUnderstood));
        Assert.Equal("The file states AutomaticCheckEnabled, and not as a boolean, which is what it was when this was verified.", readings.Of(Protection.AutomaticUpdateCheck).Detail);
    }

    [Fact]
    public void A_file_that_cannot_be_read_leaves_every_switch_not_read_with_the_reason()
    {
        var missing = new AutomaticUpdatesSource(_files, _folder.File("nothing.plist")).Read(At);
        var refusedFile = _folder.Write("refused.plist", Fixtures.SoftwareUpdateBinary);
        File.SetUnixFileMode(refusedFile, UnixFileMode.None);
        var refused = new AutomaticUpdatesSource(_files, refusedFile).Read(At);
        var notADictionary = Updates(Write(new List(new Bool(true)))).Read(At);
        var cut = Updates(Fixtures.SoftwareUpdateBinary[..200]).Read(At);

        Assert.Equal(UpdateSwitches, missing.Select(reading => reading.Protection));
        Assert.All(missing, reading => IsNotRead(reading, NotReadReason.NotThere, "It is not there."));
        Assert.All(refused, reading => IsNotRead(reading, NotReadReason.Refused, "macOS refused to open it for the account SwitchBoard runs as."));
        Assert.All(notADictionary, reading => IsNotRead(reading, NotReadReason.NotUnderstood, "It is a property list, and not the dictionary it was when this was verified."));
        Assert.All(cut, reading => IsNotRead(reading, NotReadReason.NotUnderstood));
        Assert.Equal(5, refused.Count);
    }

    // ---- automatic login and the guest account ----------------------------------------------------------------

    private LoginWindowSource Login(byte[] file) => new(_files, _folder.Write("com.apple.loginwindow.plist", file));

    private LoginWindowSource Login(params (string Key, Node Value)[] entries) =>
        Login(Write(new Dict([.. entries.Select(entry => ((Node)new Text(entry.Key), entry.Value))])));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_Mac_that_names_no_account_to_log_in_and_has_no_guest_is_protected_on_both(bool binary)
    {
        var readings = Login(binary ? Fixtures.LoginWindowBinary : System.Text.Encoding.UTF8.GetBytes(Fixtures.LoginWindowXml)).Read(At);

        IsOff(readings.Of(Protection.AutomaticLogin), "The file names no account to log in when this Mac starts.");
        IsOff(readings.Of(Protection.GuestAccount), "GuestEnabled is false in the file.");
        Assert.All(readings, reading => Assert.Equal(ReadingStanding.Protected, StandsWhenVerified(reading)));
        Assert.All(readings, reading => Assert.Equal(_folder.File("com.apple.loginwindow.plist"), reading.Source));
        Assert.Equal([Protection.AutomaticLogin, Protection.GuestAccount], readings.Select(reading => reading.Protection));
    }

    // SECURITY INVARIANT: for both, on is the exposed way, and the reading stands exposed. Whose name the file
    // holds is never put in the reading: it says that there is one.
    [Fact]
    public void A_Mac_that_logs_an_account_in_by_itself_and_has_a_guest_is_exposed_on_both_and_the_account_is_not_named()
    {
        var readings = Login(("autoLoginUser", new Text("avery")), ("GuestEnabled", new Bool(true)), ("lastUserName", new Text("avery"))).Read(At);

        var automatic = readings.Of(Protection.AutomaticLogin);
        IsOn(automatic, "The file names an account to log in when this Mac starts.");
        Assert.Equal(ReadingStanding.Exposed, automatic.Standing);
        IsOn(readings.Of(Protection.GuestAccount), "GuestEnabled is true in the file.");
        Assert.Equal(ReadingStanding.Exposed, readings.Of(Protection.GuestAccount).Standing);
        Assert.All(readings, reading =>
        {
            Assert.DoesNotContain("avery", reading.Detail, StringComparison.Ordinal);
            Assert.Empty(reading.Members);
        });
    }

    // No name is the file saying "off". Anything else under that key that is not a name is not understood, and
    // a guest account the file says nothing of is not read.
    [Fact]
    public void What_the_file_states_in_another_way_than_it_did_is_not_read()
    {
        var emptyName = Login(("autoLoginUser", new Text(string.Empty)), ("GuestEnabled", new Bool(false))).Read(At);
        var numberForName = Login(("autoLoginUser", new Integer(501)), ("GuestEnabled", new Integer(1))).Read(At);
        var nothingOfTheGuest = Login(("lastUserName", new Text("avery"))).Read(At);

        IsNotRead(emptyName.Of(Protection.AutomaticLogin), NotReadReason.NotUnderstood, "The file states autoLoginUser, and as an empty name.");
        IsOff(emptyName.Of(Protection.GuestAccount), "GuestEnabled is false in the file.");
        IsNotRead(numberForName.Of(Protection.AutomaticLogin), NotReadReason.NotUnderstood, "The file states autoLoginUser, and not as text, which is what it was when this was verified.");
        IsNotRead(numberForName.Of(Protection.GuestAccount), NotReadReason.NotUnderstood, "The file states GuestEnabled, and not as a boolean, which is what it was when this was verified.");
        IsOff(nothingOfTheGuest.Of(Protection.AutomaticLogin), "The file names no account to log in when this Mac starts.");
        IsNotRead(nothingOfTheGuest.Of(Protection.GuestAccount), NotReadReason.NotThere, "The file does not state GuestEnabled. What macOS then does is its own default, which is not read here.");
    }

    // macOS switches automatic login off by taking the name out of the file, so a file that was read and names
    // nobody is "off", and that holds for a file with nothing in it at all. It is the one place where what is
    // missing is an answer, and it is an answer only of a file that was read: the next test is its other half.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_file_with_nothing_in_it_names_no_account_to_log_in_and_says_nothing_of_the_guest(bool binary)
    {
        var readings = Login(binary ? Write(new Dict()) : System.Text.Encoding.UTF8.GetBytes("<plist version=\"1.0\"><dict/></plist>")).Read(At);

        IsOff(readings.Of(Protection.AutomaticLogin), "The file names no account to log in when this Mac starts.");
        Assert.Equal(ReadingStanding.Protected, StandsWhenVerified(readings.Of(Protection.AutomaticLogin)));
        IsNotRead(readings.Of(Protection.GuestAccount), NotReadReason.NotThere, "The file does not state GuestEnabled. What macOS then does is its own default, which is not read here.");
    }

    // A file that cannot be read says nothing: automatic login is not "off" because no name was found in a
    // file that was never opened.
    [Fact]
    public void A_file_that_cannot_be_read_leaves_both_not_read()
    {
        var real = _folder.Write("real.plist", Fixtures.LoginWindowBinary);
        var link = _folder.File("link.plist");
        File.CreateSymbolicLink(link, real);

        var missing = new LoginWindowSource(_files, _folder.File("nothing.plist")).Read(At);
        var linked = new LoginWindowSource(_files, link).Read(At);

        var empty = Login(Array.Empty<byte>()).Read(At);
        var notADictionary = Login(Write(new List())).Read(At);

        Assert.Equal(2, missing.Count);
        Assert.All(missing, reading => IsNotRead(reading, NotReadReason.NotThere));
        Assert.All(linked, reading => IsNotRead(reading, NotReadReason.NotUnderstood, "It is a link, or is reached through one, and links are not followed."));
        Assert.All(empty, reading => IsNotRead(reading, NotReadReason.NotUnderstood));
        Assert.All(notADictionary, reading => IsNotRead(reading, NotReadReason.NotUnderstood, "It is a property list, and not the dictionary it was when this was verified."));
    }

    // ---- a macOS that does not have the calls ---------------------------------------------------------------

    public static TheoryData<bool, Exception> NotThere => new()
    {
        { true, new EntryPointNotFoundException("Unable to find an entry point named 'fstat' in shared library '/usr/lib/libSystem.B.dylib'.") },
        { true, new DllNotFoundException("Unable to load shared library '/usr/lib/libSystem.B.dylib' or one of its dependencies.") },
        { false, new EntryPointNotFoundException("Unable to find an entry point named 'CFPropertyListCreateWithData'.") },
        { false, new DllNotFoundException("Unable to load shared library '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation'.") },
    };

    /// <summary>Files read on a macOS that does not have a call a file is opened by, or one the library parses it by.</summary>
    private PropertyListFile Without(bool theCallThatOpens, Exception notThere) => theCallThatOpens
        ? new PropertyListFile(PropertyListLimits.Default, (_, _) => throw notThere, bytes => _reader.Read(bytes))
        : new PropertyListFile(PropertyListLimits.Default, BoundedFile.Read, _ => throw notThere);

    // SECURITY INVARIANT: a source is asked on every version of macOS, and on one nobody verified a call a file
    // is read by may be gone, or the library that parses it. Every protection the file answers for is then not
    // read, with the reason: it is not an exception that reaches whoever asked, and nothing is guessed.
    [Theory]
    [MemberData(nameof(NotThere))]
    public void A_macOS_that_does_not_have_a_call_a_file_is_read_by_leaves_what_the_file_answers_for_not_read(bool theCallThatOpens, Exception notThere)
    {
        const string said = "This version of macOS does not have a call, or the library of one, that it is read by.";
        var files = Without(theCallThatOpens, notThere);
        var bundle = _folder.Write("XProtect.bundle/Contents/Info.plist", Fixtures.BundleInfo(MalwareDataSource.DefinitionsIdentifier, "5300"));
        var updates = _folder.Write("com.apple.SoftwareUpdate.plist", Fixtures.SoftwareUpdateBinary);
        var login = _folder.Write("com.apple.loginwindow.plist", Fixtures.LoginWindowBinary);

        var malware = new MalwareDataSource(files, bundle, bundle).Read(At);
        var switches = new AutomaticUpdatesSource(files, updates).Read(At);
        var window = new LoginWindowSource(files, login).Read(At);

        Assert.Equal((2, 5, 2), (malware.Count, switches.Count, window.Count));
        Assert.All(malware.Concat(switches).Concat(window), reading => IsNotRead(reading, NotReadReason.NotThere, said));
    }

    // The same files, with the calls there, are read: it is the calls that were missing above and nothing else.
    [Fact]
    public void With_its_calls_there_a_file_read_through_the_same_seam_is_read()
    {
        var files = new PropertyListFile(PropertyListLimits.Default, BoundedFile.Read, bytes => _reader.Read(bytes));
        var login = _folder.Write("com.apple.loginwindow.plist", Fixtures.LoginWindowBinary);

        IsOff(new LoginWindowSource(files, login).Read(At).Of(Protection.GuestAccount), "GuestEnabled is false in the file.");
    }

    // ---- what each says of itself, and the real files ---------------------------------------------------------

    [Fact]
    public void The_real_files_are_named_in_full_by_their_real_directories()
    {
        Assert.Equal("/private/var/protected/xprotect/XProtect.bundle/Contents/Info.plist", MalwareDataSource.DefinitionsFile);
        Assert.Equal("/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist", MalwareDataSource.RemoverFile);
        Assert.Equal("/Library/Preferences/com.apple.SoftwareUpdate.plist", AutomaticUpdatesSource.PreferencesFile);
        Assert.Equal("/Library/Preferences/com.apple.loginwindow.plist", LoginWindowSource.PreferencesFile);
    }

    // The real files, on the Mac the tests run on, asked as the module asks them: against its deadline, and
    // verified only on a version of macOS the sources are verified on. Whatever this Mac says, each source
    // answers with readings of a kind its protections can have, and none of them throws. Which of its files a
    // Mac has, and which keys they state, is that Mac's business.
    [Fact]
    public async Task The_real_files_are_answered_for_on_this_Mac()
    {
        var readings = await RealSources.AskAsync(
            new MalwareDataSource(_files, MalwareDataSource.DefinitionsFile, MalwareDataSource.RemoverFile),
            new AutomaticUpdatesSource(_files, AutomaticUpdatesSource.PreferencesFile),
            new LoginWindowSource(_files, LoginWindowSource.PreferencesFile));

        Assert.Equal(
            [
                Protection.MalwareDefinitions, Protection.MalwareRemover,
                Protection.AutomaticUpdateCheck, Protection.AutomaticUpdateDownload, Protection.AutomaticSystemUpdates, Protection.AutomaticConfigurationData, Protection.AutomaticCriticalUpdates,
                Protection.AutomaticLogin, Protection.GuestAccount,
            ],
            readings.Select(reading => reading.Protection));
    }
}
