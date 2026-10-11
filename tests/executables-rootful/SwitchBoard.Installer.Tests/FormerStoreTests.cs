using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The store an earlier release kept is not read by this one. It is deleted once this release is up, after an
/// upgrade or a takeover that came up and never before, by its name and nothing else, and a plan says so first.
/// </summary>
public sealed class FormerStoreTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const string Former = Prefix + "/data/switchboard.db";
    private const string Current = Prefix + "/data/switchboard-2.db";

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));
    private static readonly string[] Beside = [string.Empty, "-wal", "-shm"];

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private async Task InstalledAsync()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.ProcessListing = $"600 {_sandbox.Real($"{Prefix}/engine/current/mihomo")} -d {_sandbox.Real($"{Prefix}/engine-home")}\n";
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.Asked.Clear();
    }

    private void AnEarlierReleaseLeftItsStore()
    {
        foreach (var beside in Beside)
        {
            File.WriteAllText(_sandbox.Real(Former + beside), "the earlier release's tokens and audit trail");
        }

        File.WriteAllText(_sandbox.Real(Current), "this release's store");
        File.WriteAllText(_sandbox.Real(Current + "-wal"), "and its journal");
    }

    private bool FormerIsThere() => Beside.All(beside => File.Exists(_sandbox.Real(Former + beside)));

    private bool FormerIsGone() => Beside.All(beside => !File.Exists(_sandbox.Real(Former + beside)));

    [Fact]
    public void The_names_a_former_store_has_are_written_out_and_the_store_of_this_release_is_not_among_them()
    {
        var files = new Layout(new InstallSettings()).FormerStoreFiles;

        Assert.Equal([Former, Former + "-wal", Former + "-shm", Former + "-journal"], files);
        Assert.DoesNotContain(files, file => file.StartsWith(Current, StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_upgrade_that_came_up_deletes_the_store_of_the_earlier_release_and_says_that_tokens_are_issued_again()
    {
        await InstalledAsync();
        AnEarlierReleaseLeftItsStore();
        _sandbox.WriteBundle("1.1.0");

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.True(FormerIsGone());
        Assert.Equal("this release's store", File.ReadAllText(_sandbox.Real(Current)));
        Assert.Equal("and its journal", File.ReadAllText(_sandbox.Real(Current + "-wal")));
        Assert.Contains($"Deleted the store an earlier release kept, which this release does not read: {Former}, {Former}-wal, {Former}-shm.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Issue tokens again with: /usr/local/bin/switchboard platform access token issue", _sandbox.Said, StringComparison.Ordinal);

        // Only once the release is up.
        Assert.True(
            _sandbox.Said.IndexOf("The daemon and the web gateway run release 1.1.0.", StringComparison.Ordinal)
            < _sandbox.Said.IndexOf("Deleted the store", StringComparison.Ordinal));
    }

    // An upgrade that does not come up goes back to the earlier release, and that release needs its store.
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task An_upgrade_that_did_not_come_up_goes_back_and_the_earlier_release_still_has_its_store(bool daemonComesUp, bool dashboardIsServed)
    {
        await InstalledAsync();
        AnEarlierReleaseLeftItsStore();
        _sandbox.WriteBundle("1.1.0");
        _sandbox.Controller.DaemonIsHealthy = daemonComesUp;
        _sandbox.Controller.DashboardIsServed = dashboardIsServed;

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Contains("Going back to 1.0.0.", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(FormerIsThere());
        Assert.DoesNotContain("Deleted the store", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_plan_says_first_that_the_earlier_store_goes_with_what_it_holds_and_deletes_nothing()
    {
        await InstalledAsync();
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.DoesNotContain("store", _sandbox.Said, StringComparison.Ordinal);

        AnEarlierReleaseLeftItsStore();
        _sandbox.WriteBundle("1.1.0");

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);

        Assert.Contains($"This release keeps a store of its own and does not read the one an earlier release kept: {Former}, {Former}-wal, {Former}-shm.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Once this release is up, that one is deleted, with the tokens and the audit trail it holds. Nothing is carried over: tokens are issued again.", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(FormerIsThere());
    }

    [Fact]
    public async Task A_takeover_over_what_an_uninstalled_earlier_release_left_deletes_its_store_once_it_is_complete()
    {
        await InstalledAsync();
        AnEarlierReleaseLeftItsStore();
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);
        Assert.True(FormerIsThere());

        const int ByHand = 91000;
        _sandbox.System.ProcessListing = $"{ByHand} mihomo -d .\n";
        _sandbox.System.Alive.Add(ByHand);
        _sandbox.System.WorkingDirectories[ByHand] = _sandbox.EngineHome;
        _sandbox.System.Executables[ByHand] = _sandbox.EngineBinary;

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(FormerIsThere());
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);

        Assert.True(FormerIsGone());
        Assert.Equal("this release's store", File.ReadAllText(_sandbox.Real(Current)));
        Assert.True(
            _sandbox.Said.IndexOf("The takeover is complete.", StringComparison.Ordinal)
            < _sandbox.Said.IndexOf("Deleted the store", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: the directory is the daemon's account's, so what stands under a former store's name
    // may be anything. A link is removed as itself, and what it names is not touched. A directory is left.
    [Fact]
    public async Task What_stands_under_the_stores_name_is_removed_as_itself_or_left_and_nothing_it_names_is_touched()
    {
        await InstalledAsync();
        var outside = Path.Combine(_sandbox.Elsewhere, "somebody-elses");
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "precious"), "not SwitchBoard's");
        File.CreateSymbolicLink(_sandbox.Real(Former), Path.Combine(outside, "precious"));
        Directory.CreateSymbolicLink(_sandbox.Real(Former + "-wal"), outside);
        Directory.CreateDirectory(_sandbox.Real(Former + "-shm"));
        File.WriteAllText(_sandbox.Real(Former + "-shm/inside"), "whatever this is");
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard.db.kept-by-hand"), "not one of the names");

        // Offered the release that is installed: nothing is restarted, and the former store goes all the same.
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.False(File.Exists(_sandbox.Real(Former)));
        Assert.Null(new FileInfo(_sandbox.Real(Former)).LinkTarget);
        Assert.Null(new FileInfo(_sandbox.Real(Former + "-wal")).LinkTarget);
        Assert.Equal("not SwitchBoard's", File.ReadAllText(Path.Combine(outside, "precious")));
        Assert.Equal("whatever this is", File.ReadAllText(_sandbox.Real(Former + "-shm/inside")));
        Assert.Equal("not one of the names", File.ReadAllText(_sandbox.Real($"{Prefix}/data/switchboard.db.kept-by-hand")));
        Assert.Contains($"{Former}-shm is a directory, which no release made there. It is left as it is.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"Deleted the store an earlier release kept, which this release does not read: {Former}, {Former}-wal.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_no_former_store_nothing_is_deleted_and_nothing_is_said_of_one()
    {
        await InstalledAsync();
        File.WriteAllText(_sandbox.Real(Current), "this release's store");
        _sandbox.WriteBundle("1.1.0");

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal("this release's store", File.ReadAllText(_sandbox.Real(Current)));
        Assert.DoesNotContain("store", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Checking_an_installation_warns_of_a_store_an_earlier_release_left_and_does_not_fail_for_it()
    {
        await InstalledAsync();
        AnEarlierReleaseLeftItsStore();

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        Assert.Contains("warn", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("the store of an earlier release is still there", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("'upgrade', run from the folder of the release that is installed, deletes it.", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(FormerIsThere());
    }
}
