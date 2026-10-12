using System.Net;
using System.Security.Cryptography;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The two identities the installer makes on the Mac, for the daemon and for the web gateway: who may read
/// each file, when a key is made again, what is kept of the one before, and what an account is told about a
/// trust that is its own. Everything is installed into the installer's rehearsal sandbox, and the keys here
/// are made for the test and are gone with it.
/// </summary>
public sealed class IdentityTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const string Logs = "/Library/Logs/SwitchBoard";
    private const string DaemonCertificate = Prefix + "/identity/daemon.crt";
    private const string DaemonKey = Prefix + "/identity/daemon/daemon.key";
    private const string DashboardCertificate = Prefix + "/identity/dashboard.crt";
    private const string DashboardKey = Prefix + "/identity/web/dashboard.key";
    private const string PreviousCertificate = Prefix + "/identity/dashboard.previous.crt";
    private const string DaemonJob = "local.switchboard.daemon";
    private const string WebJob = "local.switchboard.web";
    private const string TrustWord = "switchboard platform dashboard trust";
    private const string UntrustWord = "switchboard platform dashboard untrust";

    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private PathInfo Stat(string installedPath) => _sandbox.System.Stat(installedPath);

    private void Staged() => Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

    private async Task InstalledAsync()
    {
        Staged();
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.ProcessListing = $"600 {_sandbox.Real($"{Prefix}/engine/current/mihomo")} -d {_sandbox.Real($"{Prefix}/engine-home")}\n";
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.Asked.Clear();
        _sandbox.Controller.BoundTo.Clear();
    }

    /// <summary>Whether a certificate states the public key of the key in a file.</summary>
    private bool BelongTogether(string certificatePath, string keyPath)
    {
        using var certificate = _sandbox.InstalledCertificate(certificatePath);
        using var key = ECDsa.Create();
        key.ImportFromPem(_sandbox.ReadInstalled(keyPath));
        return key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(certificate.PublicKey.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Every installed file that holds a private key.</summary>
    private IReadOnlyList<string> FilesHoldingAKey() =>
        [.. _sandbox.InstalledFiles().Where(file => File.ReadAllText(_sandbox.Root + file).Contains("PRIVATE KEY", StringComparison.Ordinal))];

    /// <summary>What a key file holds between its two marker lines: what would give the key away wherever it turned up.</summary>
    private string KeyMaterial(string keyPath) =>
        string.Concat(_sandbox.ReadInstalled(keyPath).Split('\n').Where(line => line.Length > 0 && !line.StartsWith("-----", StringComparison.Ordinal)));

    private IReadOnlyList<string> FilesHolding(string text) =>
        [.. _sandbox.InstalledFiles().Where(file => string.Concat(File.ReadAllText(_sandbox.Root + file).Split('\n')).Contains(text, StringComparison.Ordinal))];

    // ---- what is made, and for whom ---------------------------------------------------------------------------------

    // SECURITY INVARIANT: a certificate is for everyone to read, because it is what a client binds to. A key is
    // root's, in a directory only its program's own group can enter, readable by that group and by nobody
    // else, and no account but root can replace either.
    [Fact]
    public void Staging_makes_the_two_identities_each_for_exactly_who_may_use_it()
    {
        Staged();

        Assert.True(Stat($"{Prefix}/identity").Is(PathKind.Directory, "root", "wheel", 755));
        Assert.True(Stat(DaemonCertificate).Is(PathKind.File, "root", "wheel", 644));
        Assert.True(Stat($"{Prefix}/identity/daemon").Is(PathKind.Directory, "root", "_switchboard", 750));
        Assert.True(Stat(DaemonKey).Is(PathKind.File, "root", "_switchboard", 640));
        Assert.True(Stat(DashboardCertificate).Is(PathKind.File, "root", "wheel", 644));
        Assert.True(Stat($"{Prefix}/identity/web").Is(PathKind.Directory, "root", "_switchboard_web", 750));
        Assert.True(Stat(DashboardKey).Is(PathKind.File, "root", "_switchboard_web", 640));

        // The modes are what the files really have, and not only what was written down for them.
        Assert.Equal(OwnerOnly | UnixFileMode.GroupRead, File.GetUnixFileMode(_sandbox.Real(DaemonKey)));
        Assert.Equal(OwnerOnly | UnixFileMode.GroupRead, File.GetUnixFileMode(_sandbox.Real(DashboardKey)));
        Assert.Equal(OwnerOnly | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute, File.GetUnixFileMode(_sandbox.Real($"{Prefix}/identity/daemon")));
        Assert.Equal(OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead, File.GetUnixFileMode(_sandbox.Real(DashboardCertificate)));

        // Each is within its scope on the day it was made, and each certificate belongs to its own key.
        using var daemon = _sandbox.InstalledCertificate(DaemonCertificate);
        using var dashboard = _sandbox.InstalledCertificate(DashboardCertificate);
        Assert.Empty(CertificateScope.Daemon.Violations(daemon, _sandbox.Time.Now));
        Assert.Empty(CertificateScope.Dashboard.Violations(dashboard, _sandbox.Time.Now));
        Assert.NotEmpty(CertificateScope.Dashboard.Wider(daemon));
        Assert.True(BelongTogether(DaemonCertificate, DaemonKey));
        Assert.True(BelongTogether(DashboardCertificate, DashboardKey));
        Assert.False(BelongTogether(DaemonCertificate, DashboardKey));

        // SECURITY INVARIANT: a key is in its one file and nowhere else: not in the record, not in a job
        // definition, not in what the installer says.
        Assert.Equal([DaemonKey, DashboardKey], FilesHoldingAKey());
        Assert.Equal([DaemonKey], FilesHolding(KeyMaterial(DaemonKey)));
        Assert.DoesNotContain("PRIVATE KEY", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain(KeyMaterial(DaemonKey)[..40], _sandbox.Said, StringComparison.Ordinal);

        // Nothing was replaced, so nothing is kept of a certificate before.
        Assert.False(File.Exists(_sandbox.Real(PreviousCertificate)));
    }

    [Fact]
    public void Staging_makes_each_program_a_directory_for_its_served_key_and_one_for_its_own_log()
    {
        Staged();

        // SECURITY INVARIANT: the directory a Mac keeps a served key in is its program's account's alone. What
        // is above it is root's, so the account can empty it and cannot put another in its place.
        Assert.True(Stat($"{Prefix}/run/daemon").Is(PathKind.Directory, "root", "_switchboard", 750));
        Assert.True(Stat($"{Prefix}/run/daemon/scratch").Is(PathKind.Directory, "_switchboard", "_switchboard", 700));
        Assert.True(Stat($"{Prefix}/run/web").Is(PathKind.Directory, "root", "_switchboard_web", 750));
        Assert.True(Stat($"{Prefix}/run/web/scratch").Is(PathKind.Directory, "_switchboard_web", "_switchboard_web", 700));
        Assert.Equal(OwnerOnly | UnixFileMode.UserExecute, File.GetUnixFileMode(_sandbox.Real($"{Prefix}/run/daemon/scratch")));

        // What the program itself holds a directory to, before it empties it: the name, no link, nobody else.
        Assert.Empty(ServingKeyScratch.Violations(_sandbox.Real($"{Prefix}/run/daemon/scratch")));
        Assert.Empty(ServingKeyScratch.Violations(_sandbox.Real($"{Prefix}/run/web/scratch")));

        // Each program rolls a log of its own; launchd's file beside it takes what is said before it can.
        Assert.True(Stat($"{Logs}/daemon").Is(PathKind.Directory, "_switchboard", "admin", 750));
        Assert.True(Stat($"{Logs}/web").Is(PathKind.Directory, "_switchboard_web", "admin", 750));
        Assert.True(Stat($"{Logs}/daemon.log").Is(PathKind.File, "_switchboard", "admin", 640));
        Assert.True(Stat($"{Logs}/web.log").Is(PathKind.File, "_switchboard_web", "admin", 640));
    }

    // SECURITY INVARIANT: what a browser talks to runs as an account of its own. Everything that is its
    // account's, or its group's, is on this list, and nothing of the daemon's is: not the daemon's key, not
    // the socket's directory, not the database.
    [Fact]
    public void The_web_gateways_account_is_given_exactly_this_and_nothing_of_the_daemons()
    {
        Staged();

        var given = File.ReadAllLines(Path.Combine(_sandbox.Root, ".switchboard-rehearsal"))
            .Where(line => line.StartsWith("own\t", StringComparison.Ordinal) && line.Split('\t')[2..4].Contains("_switchboard_web"))
            .Select(line => string.Join(' ', line.Split('\t')[1..]));

        Assert.Equal(
            [
                $"{Prefix}/identity/web root _switchboard_web 750",
                $"{Prefix}/identity/web/dashboard.key root _switchboard_web 640",
                $"{Prefix}/run/web root _switchboard_web 750",
                $"{Prefix}/run/web/scratch _switchboard_web _switchboard_web 700",
                $"{Logs}/web _switchboard_web admin 750",
                $"{Logs}/web.log _switchboard_web admin 640",
            ],
            given);
    }

    // The three words about the dashboard's certificate run as the person who types them, not through sudo.
    // So that person's account has to be able to reach and run the command of the current release, and to
    // read the certificate: everything on the way is open to everyone, and nothing on it is writable by anyone
    // but root. The keys are on no such way.
    [Fact]
    public void Any_account_can_run_the_installed_command_and_read_the_dashboards_certificate_and_no_key()
    {
        Staged();
        const UnixFileMode Enter = UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        const UnixFileMode Write = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;

        string[] directories = [Prefix, $"{Prefix}/releases", $"{Prefix}/releases/1.0.0", $"{Prefix}/releases/1.0.0/cli", $"{Prefix}/identity"];
        Assert.All(directories, directory =>
        {
            Assert.True(Stat(directory).Is(PathKind.Directory, "root", "wheel", 755), directory);
            Assert.Equal(Enter, File.GetUnixFileMode(_sandbox.Real(directory)) & (Enter | Write));
        });
        Assert.Equal("releases/1.0.0", Stat($"{Prefix}/current").LinkTarget);

        Assert.True(Stat($"{Prefix}/releases/1.0.0/cli/switchboard").Is(PathKind.File, "root", "wheel", 755));
        Assert.Equal(Enter, File.GetUnixFileMode(_sandbox.Real($"{Prefix}/current/cli/switchboard")) & (Enter | Write));
        Assert.True(Stat(DashboardCertificate).Is(PathKind.File, "root", "wheel", 644));
        Assert.Equal(UnixFileMode.OtherRead, File.GetUnixFileMode(_sandbox.Real(DashboardCertificate)) & (Enter | Write));

        // The command the wrapper starts for those words, and the certificate it names, are these.
        var wrapper = _sandbox.ReadInstalled("/usr/local/bin/switchboard");
        Assert.Contains($"PREFIX=\"{Prefix}\"", wrapper, StringComparison.Ordinal);
        Assert.Contains("SWITCHBOARD_DASHBOARD_CERTIFICATE=\"$PREFIX/identity/dashboard.crt\"", wrapper, StringComparison.Ordinal);
        Assert.Contains("set -- \"$PREFIX/current/cli/switchboard\" \"$@\"", wrapper, StringComparison.Ordinal);
        Assert.Contains("exec /usr/bin/env -i", wrapper, StringComparison.Ordinal);

        // Nobody but root and one group gets as far as a key.
        Assert.All(
            new[] { $"{Prefix}/identity/daemon", $"{Prefix}/identity/web" },
            directory => Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(_sandbox.Real(directory)) & (Enter | UnixFileMode.OtherWrite)));
    }

    // Everything is shown before anything is done.
    [Fact]
    public void A_plan_shows_every_directory_both_identities_and_the_words_an_account_runs_and_makes_nothing()
    {
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);

        foreach (var shown in new[]
        {
            $"  change  {Prefix}/identity is root:wheel 755",
            $"  change  {Prefix}/identity/daemon is root:_switchboard 750",
            $"  change  {Prefix}/identity/web is root:_switchboard_web 750",
            $"  change  {Prefix}/run/daemon is root:_switchboard 750",
            $"  change  {Prefix}/run/daemon/scratch is _switchboard:_switchboard 700",
            $"  change  {Prefix}/run/web is root:_switchboard_web 750",
            $"  change  {Prefix}/run/web/scratch is _switchboard_web:_switchboard_web 700",
            $"  change  {Logs}/daemon is _switchboard:admin 750",
            $"  change  {Logs}/web is _switchboard_web:admin 750",
            $"  change  The daemon has a key and a certificate of its own, made on this Mac ({DaemonCertificate} root:wheel 644, {DaemonKey} root:_switchboard 640)\n          make the daemon's key and certificate\n",
            $"  change  The web gateway has a key and a certificate of its own, made on this Mac ({DashboardCertificate} root:wheel 644, {DashboardKey} root:_switchboard_web 640)\n"
                + $"          make the dashboard's key and certificate. Each account that opens the dashboard then trusts it for itself: {TrustWord}\n",
            $"The dashboard is served at https://switchboard.localhost:7781. A browser accepts it once the account that opens it has run, as itself: {TrustWord}",
            "'uninstall --purge' removes the dashboard's certificate, and an account that",
            $"trusted it trusts it still. Before that, each such account runs: {UntrustWord}",
        })
        {
            Assert.Contains(shown, _sandbox.Said, StringComparison.Ordinal);
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(_sandbox.Root));
    }

    [Fact]
    public void The_installer_says_that_it_made_the_dashboards_certificate_and_prints_the_word_that_trusts_it()
    {
        Staged();

        using var dashboard = _sandbox.InstalledCertificate(DashboardCertificate);
        Assert.Contains(
            $"    Made the dashboard's key and certificate, for https://switchboard.localhost:7781 and for nothing else. Its key is {ServerPin.Of(dashboard)}; it holds until 2027-10-10 11:55Z.\n"
            + "    No account trusts it yet, and the installer changes no account's trust. Each account that opens the dashboard runs, as itself and without sudo:\n"
            + $"      {TrustWord}\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.DoesNotContain(UntrustWord, _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void Staging_again_makes_no_new_key()
    {
        Staged();
        var (daemon, dashboard) = (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate));
        var (daemonKey, dashboardKey) = (KeyMaterial(DaemonKey), KeyMaterial(DashboardKey));

        // Most of a year later, and still more than thirty days before the dashboard's certificate runs out.
        _sandbox.Time.Now = _sandbox.Time.Now.AddDays(330);
        Staged();

        Assert.DoesNotContain("change ", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal((daemon, dashboard), (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate)));
        Assert.Equal((daemonKey, dashboardKey), (KeyMaterial(DaemonKey), KeyMaterial(DashboardKey)));
    }

    // ---- how a key is written ---------------------------------------------------------------------------------------

    // SECURITY INVARIANT: a file never exists with wider permissions than its final ones. Whoever creates it is
    // not yet who it is for, and its group is at first the directory's, so it is its creator's alone until it
    // has been given its owner and its group, and has its mode only after that.
    [Theory]
    [InlineData(640)]
    [InlineData(644)]
    [InlineData(600)]
    [InlineData(755)]
    public void A_file_is_its_creators_alone_until_it_has_its_owner_and_group(int mode)
    {
        var directory = Directory.CreateTempSubdirectory("switchboard-place-").FullName;
        try
        {
            var final = Path.Combine(directory, "daemon.key");
            var temporary = final + MacSystem.Unfinished;
            var wanted = (UnixFileMode)Convert.ToInt32(mode.ToString(System.Globalization.CultureInfo.InvariantCulture), 8);
            UnixFileMode? whenGiven = null;
            var inPlaceWhenGiven = true;

            MacSystem.Place(temporary, final, "a key"u8.ToArray(), wanted, () =>
            {
                whenGiven = File.GetUnixFileMode(temporary);
                inPlaceWhenGiven = File.Exists(final);
            });

            Assert.Equal(wanted & (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute), whenGiven);
            Assert.False(inPlaceWhenGiven);
            Assert.Equal(wanted, File.GetUnixFileMode(final));
            Assert.Equal("a key", File.ReadAllText(final));
            Assert.False(File.Exists(temporary));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    // SECURITY INVARIANT: a file is created only where nothing is, and moved into place by a rename, which
    // replaces a name and follows nothing. So it is never written through a link, wherever one was put.
    [Fact]
    public void A_file_is_never_written_through_a_link_in_its_place_or_in_the_place_it_is_written_at_first()
    {
        var directory = Directory.CreateTempSubdirectory("switchboard-place-").FullName;
        try
        {
            var elsewhere = Path.Combine(directory, "somebody-elses");
            File.WriteAllText(elsewhere, "not SwitchBoard's");
            var final = Path.Combine(directory, "daemon.key");
            var temporary = final + MacSystem.Unfinished;

            // A link where the file is first written: nothing is created there, and nothing is given a mode.
            File.CreateSymbolicLink(temporary, elsewhere);
            Assert.Throws<IOException>(() => MacSystem.Place(temporary, final, "a key"u8.ToArray(), OwnerOnly | UnixFileMode.GroupRead, () => { }));
            Assert.Equal("not SwitchBoard's", File.ReadAllText(elsewhere));
            Assert.False(File.Exists(final));
            File.Delete(temporary);

            // A link where the file belongs: the link is replaced, and what it named is not written.
            File.CreateSymbolicLink(final, elsewhere);
            MacSystem.Place(temporary, final, "a key"u8.ToArray(), OwnerOnly | UnixFileMode.GroupRead, () => { });
            Assert.Null(new FileInfo(final).LinkTarget);
            Assert.Equal("a key", File.ReadAllText(final));
            Assert.Equal("not SwitchBoard's", File.ReadAllText(elsewhere));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(DaemonKey)]
    [InlineData(DaemonCertificate)]
    [InlineData(DashboardKey)]
    [InlineData(PreviousCertificate)]
    public void A_link_where_a_key_or_a_certificate_belongs_blocks_and_nothing_is_written_or_read_through_it(string path)
    {
        Staged();
        var elsewhere = _sandbox.WriteRootsSecret();
        File.Delete(_sandbox.Real(path));
        File.CreateSymbolicLink(_sandbox.Real(path), elsewhere);

        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains($"{path} exists and is not a regular file.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Stage.Apply(_sandbox.NewRun()));

        Assert.Equal($"private-key: {Sandbox.RootsSecret}\n", File.ReadAllText(elsewhere));
        Assert.Equal(elsewhere, new FileInfo(_sandbox.Real(path)).LinkTarget);
        Assert.DoesNotContain(Sandbox.RootsSecret, _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void A_link_left_where_a_key_is_first_written_is_removed_and_not_followed()
    {
        Staged();
        var elsewhere = _sandbox.WriteRootsSecret();
        File.Delete(_sandbox.Real(DaemonKey));
        File.CreateSymbolicLink(_sandbox.Real(DaemonKey) + MacSystem.Unfinished, elsewhere);

        Staged();

        Assert.Equal($"private-key: {Sandbox.RootsSecret}\n", File.ReadAllText(elsewhere));
        Assert.True(BelongTogether(DaemonCertificate, DaemonKey));
        Assert.Equal(["daemon.key"], _sandbox.System.ListDirectory($"{Prefix}/identity/daemon"));
    }

    // A key is never kept beyond its certificate, and neither is one that never got one: what a run that was
    // stopped between writing a key and moving it into place left is removed, and the key that is in place stays.
    [Fact]
    public void A_key_that_an_interrupted_run_left_is_removed_and_no_new_one_is_made_for_it()
    {
        Staged();
        var before = KeyMaterial(DashboardKey);
        File.WriteAllText(_sandbox.Real(DashboardKey) + MacSystem.Unfinished, "-----BEGIN PRIVATE KEY-----\nleft\n-----END PRIVATE KEY-----\n");

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"remove {DashboardKey}.installing, a key that an interrupted run left", _sandbox.Said, StringComparison.Ordinal);
        Staged();

        Assert.Equal(["dashboard.key"], _sandbox.System.ListDirectory($"{Prefix}/identity/web"));
        Assert.Equal(before, KeyMaterial(DashboardKey));
        Assert.Equal([DaemonKey, DashboardKey], FilesHoldingAKey());
    }

    // ---- when a key is made again -----------------------------------------------------------------------------------

    public static TheoryData<string, string> WhatIsNotAsItWasMade => new()
    {
        { "a key that everyone may read", "is root:_switchboard 644, and a key is root:_switchboard 640: someone else may have read it" },
        { "a key that another group may read", "is root:staff 640, and a key is root:_switchboard 640: someone else may have read it" },
        { "a key that is not root's", "is _switchboard:_switchboard 640, and a key is root:_switchboard 640: someone else may have read it" },
        { "no key", $"there is no key at {DaemonKey}" },
        { "no certificate", $"there is a key at {DaemonKey} and no certificate for it" },
        { "a certificate of another key", $"the certificate at {DaemonCertificate} does not belong to the key at {DaemonKey}" },
        { "a key of another kind", $"the certificate at {DaemonCertificate} does not belong to the key at {DaemonKey}" },
        { "a certificate that answers to another name", "its certificate is outside its scope. It answers to localhost, switchboard.example, 127.0.0.1, ::1, and may answer to localhost, 127.0.0.1, ::1 and nothing else." },
        { "a certificate that holds for ten years", "its certificate is outside its scope. It holds for 3650 days, and may hold for 1825." },
        { "what is no certificate", $"{DaemonCertificate} cannot be read as a certificate" },
    };

    // SECURITY INVARIANT: an identity is served with only as it was made. A key that someone else could have
    // read, a certificate outside its scope, and a certificate and a key that do not belong together are each
    // said, with the reason, and both are made again: the old key is gone when that is done.
    [Theory]
    [MemberData(nameof(WhatIsNotAsItWasMade))]
    public void An_identity_that_is_not_as_it_was_made_is_said_and_is_made_again(string what, string said)
    {
        Staged();
        var (pinBefore, keyBefore) = (_sandbox.InstalledPin(DaemonCertificate), KeyMaterial(DaemonKey));
        var dashboardBefore = _sandbox.InstalledPin(DashboardCertificate);

        TransportIdentity Wider(CertificateScope scope) => TransportIdentity.Make(scope, _sandbox.Time.Now);
        void Put(TransportIdentity pair)
        {
            File.WriteAllText(_sandbox.Real(DaemonCertificate), pair.CertificatePem);
            File.WriteAllText(_sandbox.Real(DaemonKey), pair.KeyPem);
        }

        switch (what)
        {
            case "a key that everyone may read":
                _sandbox.Reown(DaemonKey, "root", "_switchboard", 644);
                break;
            case "a key that another group may read":
                _sandbox.Reown(DaemonKey, "root", "staff", 640);
                break;
            case "a key that is not root's":
                _sandbox.Reown(DaemonKey, "_switchboard", "_switchboard", 640);
                break;
            case "no key":
                File.Delete(_sandbox.Real(DaemonKey));
                break;
            case "no certificate":
                File.Delete(_sandbox.Real(DaemonCertificate));
                break;
            case "a certificate of another key":
                File.WriteAllText(_sandbox.Real(DaemonCertificate), TransportIdentity.Make(CertificateScope.Daemon, _sandbox.Time.Now).CertificatePem);
                break;
            case "a key of another kind":
                using (var rsa = RSA.Create(2048))
                {
                    File.WriteAllText(_sandbox.Real(DaemonKey), rsa.ExportPkcs8PrivateKeyPem());
                }

                break;
            case "a certificate that answers to another name":
                Put(Wider(CertificateScope.Daemon with { Names = ["localhost", "switchboard.example"] }));
                break;
            case "a certificate that holds for ten years":
                Put(Wider(CertificateScope.Daemon with { Lifetime = TimeSpan.FromDays(3650) }));
                break;
            default:
                File.WriteAllText(_sandbox.Real(DaemonCertificate), "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n");
                break;
        }

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"          make the daemon's key and certificate again: {(said.StartsWith("is ", StringComparison.Ordinal) ? $"{DaemonKey} {said}" : said)}\n", _sandbox.Said, StringComparison.Ordinal);
        Staged();

        Assert.NotEqual(pinBefore, _sandbox.InstalledPin(DaemonCertificate));
        Assert.True(BelongTogether(DaemonCertificate, DaemonKey));
        Assert.True(Stat(DaemonKey).Is(PathKind.File, "root", "_switchboard", 640));
        using (var made = _sandbox.InstalledCertificate(DaemonCertificate))
        {
            Assert.Empty(CertificateScope.Daemon.Violations(made, _sandbox.Time.Now));
        }

        // The old key is deleted in the step that makes the new one, and the other identity is left alone.
        Assert.Empty(FilesHolding(keyBefore));
        Assert.Equal([DaemonKey, DashboardKey], FilesHoldingAKey());
        Assert.Equal(dashboardBefore, _sandbox.InstalledPin(DashboardCertificate));
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.DoesNotContain("change ", _sandbox.Said, StringComparison.Ordinal);
    }

    // A certificate that is as it should be and only belongs to the wrong account is given back, and no new
    // key is made for that: it is public, and it is still the certificate of the key.
    [Fact]
    public void A_certificate_that_only_has_another_owner_or_mode_is_put_right_without_a_new_key()
    {
        Staged();
        var before = _sandbox.InstalledPin(DashboardCertificate);
        _sandbox.Reown(DashboardCertificate, "root", "wheel", 664);

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains($"          set ownership and mode of {DashboardCertificate}\n", _sandbox.Said, StringComparison.Ordinal);
        Staged();

        Assert.True(Stat(DashboardCertificate).Is(PathKind.File, "root", "wheel", 644));
        Assert.Equal(before, _sandbox.InstalledPin(DashboardCertificate));
        Assert.False(File.Exists(_sandbox.Real(PreviousCertificate)));
    }

    // The certificate an account may have trusted is kept when it is replaced, one only and without its key,
    // so that the account can still find it to take the trust away.
    [Fact]
    public void The_dashboards_certificate_that_is_replaced_is_kept_one_only_and_its_key_is_not()
    {
        Staged();
        var first = _sandbox.ReadInstalled(DashboardCertificate);
        var firstKey = KeyMaterial(DashboardKey);

        File.Delete(_sandbox.Real(DashboardKey));
        Staged();

        var second = _sandbox.ReadInstalled(DashboardCertificate);
        Assert.NotEqual(first, second);
        Assert.Equal(first, _sandbox.ReadInstalled(PreviousCertificate));
        Assert.True(Stat(PreviousCertificate).Is(PathKind.File, "root", "wheel", 644));
        Assert.Empty(FilesHolding(firstKey));
        Assert.Contains(
            $"    The certificate it replaces is kept, without its key, at {PreviousCertificate}. An account that trusted that one takes the trust away with:\n"
            + $"      {UntrustWord} --certificate \"{PreviousCertificate}\"\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.Contains($"      {TrustWord}\n", _sandbox.Said, StringComparison.Ordinal);

        // Replaced once more: the one before that is gone.
        var secondKey = KeyMaterial(DashboardKey);
        File.Delete(_sandbox.Real(DashboardKey));
        Staged();

        Assert.Equal(second, _sandbox.ReadInstalled(PreviousCertificate));
        Assert.Empty(FilesHolding(firstKey));
        Assert.Empty(FilesHolding(secondKey));
        Assert.Equal(["daemon", "daemon.crt", "dashboard.crt", "dashboard.previous.crt", "web"], _sandbox.System.ListDirectory($"{Prefix}/identity"));
        Assert.Equal([DaemonKey, DashboardKey], FilesHoldingAKey());
    }

    // ---- what an upgrade makes again --------------------------------------------------------------------------------

    // Nothing but SwitchBoard's own programs binds to the daemon's identity, so it is made again with every
    // release, and both programs are started on it: the daemon serves with the new key, the web gateway binds
    // to it, and the installer accepts the daemon only by it.
    [Fact]
    public async Task An_upgrade_makes_the_daemons_identity_again_and_starts_both_programs_on_it()
    {
        await InstalledAsync();
        var (daemonBefore, dashboardBefore) = (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate));
        var keyBefore = KeyMaterial(DaemonKey);
        _sandbox.WriteBundle("1.1.0");

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains("  'upgrade' to release 1.1.0 also makes the daemon's key and certificate again, as with every release", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(daemonBefore, _sandbox.InstalledPin(DaemonCertificate));

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        var daemonAfter = _sandbox.InstalledPin(DaemonCertificate);
        Assert.NotEqual(daemonBefore, daemonAfter);
        Assert.True(BelongTogether(DaemonCertificate, DaemonKey));
        Assert.Empty(FilesHolding(keyBefore));
        Assert.Contains("Making the daemon's key and certificate again, as with every release.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal([("daemon", daemonAfter!.Value), ("dashboard", dashboardBefore!.Value)], _sandbox.Controller.BoundTo);

        // The dashboard's is the one an account trusts, so it is not made again for a release.
        Assert.Equal(dashboardBefore, _sandbox.InstalledPin(DashboardCertificate));
        Assert.False(File.Exists(_sandbox.Real(PreviousCertificate)));
        Assert.DoesNotContain(TrustWord, _sandbox.Said, StringComparison.Ordinal);
    }

    // A release that is only staged over a running installation restarts nothing, so it makes no new key: a
    // program would go on serving with the old one while the file said another.
    [Fact]
    public async Task Staging_a_newer_release_over_a_running_installation_makes_no_new_key()
    {
        await InstalledAsync();
        var before = (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate));
        _sandbox.WriteBundle("1.1.0");
        _sandbox.Time.Now = _sandbox.Time.Now.AddDays(350);

        Staged();

        Assert.Equal(before, (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate)));
        Assert.Empty(_sandbox.System.Actions);
    }

    // The dashboard's certificate holds for a year. From thirty days before it runs out a check warns, without
    // failing, and names the command that renews it; that command is 'upgrade' with the release that is
    // installed, which makes a new one, keeps the old certificate, and loads the web gateway again on the new.
    [Fact]
    public async Task The_dashboards_certificate_is_renewed_by_upgrade_once_it_is_about_to_run_out_and_not_before()
    {
        await InstalledAsync();
        var first = _sandbox.ReadInstalled(DashboardCertificate);
        var firstPin = _sandbox.InstalledPin(DashboardCertificate);
        var firstKey = KeyMaterial(DashboardKey);
        var daemon = _sandbox.InstalledPin(DaemonCertificate);

        // Thirty-one days before it runs out: nothing is said, and nothing is made.
        _sandbox.Time.Now = new DateTimeOffset(2027, 9, 9, 11, 0, 0, TimeSpan.Zero);
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.DoesNotContain("warn ", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        Assert.Contains("Release 1.0.0 is the one already installed. Nothing was restarted.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(firstPin, _sandbox.InstalledPin(DashboardCertificate));
        Assert.Empty(_sandbox.System.Actions);

        // Twenty-nine days before: the check warns and still passes, and the plan says what an upgrade would do.
        _sandbox.Time.Now = new DateTimeOffset(2027, 9, 11, 12, 0, 0, TimeSpan.Zero);
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.Contains(
            "  warn    the dashboard's certificate runs out on 2027-10-10 11:55Z, in 28 day(s)\n"
            + "          Renew it with 'upgrade', run from the folder of the release that is installed:\n"
            + "          it makes a new key and certificate and loads the web gateway again on them.\n"
            + $"          A browser refuses a certificate that has run out. An account that trusts this one then trusts the new one: {TrustWord}\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.DoesNotContain("FAILED", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("the daemon's certificate", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(firstPin, _sandbox.InstalledPin(DashboardCertificate));

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains("  'upgrade' also makes the dashboard's key and certificate again: its certificate runs out on 2027-10-10 11:55Z, in 28 day(s).", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(firstPin, _sandbox.InstalledPin(DashboardCertificate));
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.BoundTo.Clear();

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        // A new key and certificate, the old certificate kept and its key gone, and the word to trust the new one.
        var secondPin = _sandbox.InstalledPin(DashboardCertificate);
        Assert.NotEqual(firstPin, secondPin);
        Assert.True(BelongTogether(DashboardCertificate, DashboardKey));
        Assert.Equal(first, _sandbox.ReadInstalled(PreviousCertificate));
        Assert.Empty(FilesHolding(firstKey));
        Assert.Contains("Making the dashboard's key and certificate again: its certificate runs out on 2027-10-10 11:55Z, in 28 day(s).", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"      {TrustWord}\n", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"      {UntrustWord} --certificate \"{PreviousCertificate}\"\n", _sandbox.Said, StringComparison.Ordinal);

        // Only the web gateway is started again: it is the one that serves with what changed. The daemon's
        // identity is as it was, and the daemon was not touched.
        Assert.Equal([$"bootout {WebJob}", $"bootstrap {WebJob}"], _sandbox.System.Actions);
        Assert.Contains($"The web gateway does not answer as what is installed: what answers on port 7781 presented another key, {firstPin}. Loading its job again.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Release 1.0.0 is the one already installed. Loaded again, and up: the web gateway.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(daemon, _sandbox.InstalledPin(DaemonCertificate));
        Assert.Equal(("dashboard", secondPin!.Value), _sandbox.Controller.BoundTo[^1]);

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.DoesNotContain("warn ", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_that_has_run_out_is_warned_of_and_does_not_fail_the_check()
    {
        await InstalledAsync();
        _sandbox.Time.Now = new DateTimeOffset(2027, 11, 1, 0, 0, 0, TimeSpan.Zero);

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        Assert.Contains("  warn    the dashboard's certificate ran out on 2027-10-10 11:55Z\n", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Renew it with 'upgrade', run from the folder of the release that is installed:", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("FAILED", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("change ", _sandbox.Said, StringComparison.Ordinal);
    }

    // The daemon's certificate holds for five years and is made again with every release. Should an
    // installation go that long without one, the same command renews it, and both programs take it up.
    [Fact]
    public async Task The_daemons_certificate_is_renewed_the_same_way_should_it_ever_come_near_its_end()
    {
        await InstalledAsync();
        var (daemon, dashboard) = (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate));
        _sandbox.Time.Now = new DateTimeOffset(2031, 9, 20, 0, 0, 0, TimeSpan.Zero);

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.Contains("  warn    the daemon's certificate runs out on 2031-10-09 11:55Z, in 19 day(s)\n", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("it makes a new key and certificate and loads the daemon and the web gateway again on them.", _sandbox.Said, StringComparison.Ordinal);

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.NotEqual(daemon, _sandbox.InstalledPin(DaemonCertificate));
        Assert.NotEqual(dashboard, _sandbox.InstalledPin(DashboardCertificate));
        Assert.Equal([$"bootout {DaemonJob}", $"bootstrap {DaemonJob}", $"bootout {WebJob}", $"bootstrap {WebJob}"], _sandbox.System.Actions);
        Assert.Contains("Loaded again, and up: the daemon and the web gateway.", _sandbox.Said, StringComparison.Ordinal);
    }

    // What runs has to be what is on disk. A program that serves with a key other than the one in its file,
    // however that came about, has its job loaded again by 'upgrade' with the release that is installed.
    [Fact]
    public async Task An_upgrade_to_the_installed_release_loads_again_a_program_that_serves_with_another_key_than_its_file_holds()
    {
        await InstalledAsync();
        File.Delete(_sandbox.Real(DaemonKey));
        Staged();
        _sandbox.System.Actions.Clear();

        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains("  FAILED  the daemon answers on port 7780, with the key of its certificate\n          what answers on port 7780 presented another key, sha256//", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"          The check: GET https://127.0.0.1:7780/health, accepted only from the key of {DaemonCertificate}.\n", _sandbox.Said, StringComparison.Ordinal);

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal([$"bootout {DaemonJob}", $"bootstrap {DaemonJob}"], _sandbox.System.Actions);
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
    }

    // ---- what a check holds an installation to ---------------------------------------------------------------------

    public static TheoryData<string, string> WhatACheckFinds => new()
    {
        { "the identity's directory writable by its group", $"  change  {Prefix}/identity is root:wheel 755" },
        { "the key's directory open to everyone", $"  change  {Prefix}/identity/web is root:_switchboard_web 750" },
        { "the key's directory given to the account", $"  change  {Prefix}/identity/daemon is root:_switchboard 750" },
        { "the scratch directory open to its group", $"  change  {Prefix}/run/daemon/scratch is _switchboard:_switchboard 700" },
        { "the scratch directory of another account", $"  change  {Prefix}/run/web/scratch is _switchboard_web:_switchboard_web 700" },
        { "the log directory of another account", $"  change  {Logs}/web is _switchboard_web:admin 750" },
        { "a directory that is gone", $"  change  {Logs}/daemon is _switchboard:admin 750" },
        { "a key everyone may read", "  change  The web gateway has a key and a certificate of its own, made on this Mac" },
        { "a certificate everyone may write", "  change  The daemon has a key and a certificate of its own, made on this Mac" },
        { "a certificate of another key", "  change  The daemon has a key and a certificate of its own, made on this Mac" },
        { "a certificate outside its scope", "  change  The web gateway has a key and a certificate of its own, made on this Mac" },
        { "a certificate that was kept and is not root's alone", "  change  The web gateway has a key and a certificate of its own, made on this Mac" },
    };

    // Every file and directory is there for exactly who may use it, each certificate is within its scope, and
    // each belongs to its key: a check that finds otherwise fails, and says what 'stage' would put right.
    [Theory]
    [MemberData(nameof(WhatACheckFinds))]
    public async Task A_check_fails_when_an_identity_or_a_directory_is_not_as_it_was_made(string what, string said)
    {
        await InstalledAsync();
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        switch (what)
        {
            case "the identity's directory writable by its group":
                _sandbox.Reown($"{Prefix}/identity", "root", "wheel", 775);
                break;
            case "the key's directory open to everyone":
                _sandbox.Reown($"{Prefix}/identity/web", "root", "_switchboard_web", 755);
                break;
            case "the key's directory given to the account":
                _sandbox.Reown($"{Prefix}/identity/daemon", "_switchboard", "_switchboard", 750);
                break;
            case "the scratch directory open to its group":
                _sandbox.Reown($"{Prefix}/run/daemon/scratch", "_switchboard", "_switchboard", 750);
                break;
            case "the scratch directory of another account":
                _sandbox.Reown($"{Prefix}/run/web/scratch", "_switchboard", "_switchboard_web", 700);
                break;
            case "the log directory of another account":
                _sandbox.Reown($"{Logs}/web", "_switchboard", "admin", 750);
                break;
            case "a directory that is gone":
                Directory.Delete(_sandbox.Real($"{Logs}/daemon"));
                break;
            case "a key everyone may read":
                _sandbox.Reown(DashboardKey, "root", "_switchboard_web", 644);
                break;
            case "a certificate everyone may write":
                _sandbox.Reown(DaemonCertificate, "root", "wheel", 666);
                break;
            case "a certificate of another key":
                File.WriteAllText(_sandbox.Real(DaemonCertificate), TransportIdentity.Make(CertificateScope.Daemon, _sandbox.Time.Now).CertificatePem);
                break;
            case "a certificate outside its scope":
                var wider = TransportIdentity.Make(CertificateScope.Dashboard with { Addresses = [IPAddress.Loopback] }, _sandbox.Time.Now);
                File.WriteAllText(_sandbox.Real(DashboardCertificate), wider.CertificatePem);
                File.WriteAllText(_sandbox.Real(DashboardKey), wider.KeyPem);
                break;
            default:
                _sandbox.System.WriteFile(PreviousCertificate, File.ReadAllBytes(_sandbox.Real(DashboardCertificate)), "work", "staff", 644);
                break;
        }

        var files = _sandbox.InstalledFiles().Where(file => !file.EndsWith(".switchboard-rehearsal", StringComparison.Ordinal)).ToDictionary(file => file, file => File.ReadAllText(_sandbox.Root + file));

        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));

        Assert.Contains(said, _sandbox.Said, StringComparison.Ordinal);

        // A check changes nothing, also when it finds something.
        Assert.Equal(files, _sandbox.InstalledFiles().Where(file => !file.EndsWith(".switchboard-rehearsal", StringComparison.Ordinal)).ToDictionary(file => file, file => File.ReadAllText(_sandbox.Root + file)));
        Assert.Empty(_sandbox.System.Actions);
    }

    // ---- removing ---------------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: the installer never reads or changes an account's trust settings. Whether an account
    // trusts the dashboard's certificate is the account's own, so before anything is removed it is said that
    // such a trust is still there afterwards, with the word that takes it away.
    [Fact]
    public async Task A_purge_says_before_it_removes_anything_that_an_accounts_trust_outlasts_it_and_then_removes_every_key()
    {
        await InstalledAsync();

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick), _sandbox.Said);

        var said = _sandbox.Said;
        Assert.Contains("An account that trusted the dashboard's certificate trusts it still when this is done. The installer never reads or changes an account's", said, StringComparison.Ordinal);
        Assert.Contains($"trust settings, and it is about to remove the certificate. Each such account takes its trust away first, as itself: {UntrustWord}", said, StringComparison.Ordinal);
        Assert.True(said.IndexOf(UntrustWord, StringComparison.Ordinal) < said.IndexOf("Stopping ", StringComparison.Ordinal));
        Assert.True(said.IndexOf(UntrustWord, StringComparison.Ordinal) < said.IndexOf("Removed ", StringComparison.Ordinal));
        Assert.Contains($"Removed {Prefix}/identity.", said, StringComparison.Ordinal);
        Assert.Contains($"Removed {Prefix}/run.", said, StringComparison.Ordinal);
        Assert.Contains($"Removed {Logs}/daemon.", said, StringComparison.Ordinal);
        Assert.Contains($"Removed {Logs}/web.", said, StringComparison.Ordinal);

        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
        Assert.False(Directory.Exists(_sandbox.Real(Logs)));
        Assert.Empty(FilesHoldingAKey());
        Assert.DoesNotContain(_sandbox.InstalledFiles(), file => file.EndsWith(".crt", StringComparison.Ordinal));

        // It ran the tools that say which processes run, and nothing that knows of anybody's trust settings.
        Assert.DoesNotContain(_sandbox.System.Ran, program => program.Contains("security", StringComparison.Ordinal));
    }

    // Without a purge everything beneath the prefix is kept for installing again, and so are the identities:
    // an account that trusted the dashboard's certificate then does not have to trust another.
    [Fact]
    public async Task Uninstalling_keeps_the_identities_with_the_rest_and_says_that_an_accounts_trust_still_stands()
    {
        await InstalledAsync();
        var before = (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate));

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false, Quick), _sandbox.Said);

        Assert.Contains("The dashboard's key and certificate are kept with the rest, so an account that trusted the certificate trusts it still.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"The word that takes that trust away is back when SwitchBoard is installed again: {UntrustWord}", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"Kept {Prefix}: the database, the adopted configuration, the installed releases, and the keys and certificates.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal([DaemonKey, DashboardKey], FilesHoldingAKey());

        // Installed again, the dashboard is served with the certificate the account already trusts.
        const int Restarted = 91000;
        _sandbox.System.ProcessListing = $"{Restarted} mihomo -d .\n";
        _sandbox.System.Alive.Add(Restarted);
        _sandbox.System.WorkingDirectories[Restarted] = _sandbox.EngineHome;
        _sandbox.System.Executables[Restarted] = _sandbox.EngineBinary;
        Staged();
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);
        Assert.Equal(before, (_sandbox.InstalledPin(DaemonCertificate), _sandbox.InstalledPin(DashboardCertificate)));
    }

    [Fact]
    public void Removing_what_never_had_a_certificate_says_nothing_of_trust()
    {
        Staged();
        _sandbox.System.Delete($"{Prefix}/identity");

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick), _sandbox.Said);

        Assert.DoesNotContain("trust", _sandbox.Said, StringComparison.Ordinal);
    }
}
