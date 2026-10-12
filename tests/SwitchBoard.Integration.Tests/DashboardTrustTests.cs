using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Cli;
using SwitchBoard.Cli.MacOS;
using SwitchBoard.Transport;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// The words by which a person lets their own account trust the dashboard's certificate. The account's trust
/// settings are a stand-in here, so that no test changes them: what is held is what the command asks for, what
/// it refuses before asking, and what it says. The call into macOS itself is tried only where it reads.
/// </summary>
public sealed class DashboardTrustTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-dashboard-trust-tests-").FullName;
    private readonly Account _account = new();
    private readonly Dictionary<string, string?> _environment = [];

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Kept(X509Certificate2 certificate, string name = "certificate.pem", UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, certificate.ExportCertificatePem());
        SetMode(path, mode);
        return path;
    }

    private string TheDashboards() => Kept(TransportIdentity.Make(CertificateScope.Dashboard, Now).Certificate());

    private async Task<(int ExitCode, string Output, string Error)> RunAsync(params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await SwitchBoardCli.RunAsync(
            ["platform", "dashboard", .. args],
            output,
            error,
            _account,
            new At(Now),
            name => _environment.GetValueOrDefault(name));
        return (exitCode, output.ToString(), error.ToString());
    }

    // ---- show --------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Show_says_where_the_dashboard_is_what_its_certificate_is_and_that_this_account_does_not_trust_it()
    {
        var path = TheDashboards();

        var (exitCode, output, error) = await RunAsync("show", "--certificate", path);

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Contains("https://switchboard.localhost:7781", output, StringComparison.Ordinal);
        Assert.Matches("sha256//[A-Za-z0-9+/]{43}=", output);
        Assert.Contains("2027-10-11 07:55Z", output, StringComparison.Ordinal);
        Assert.Contains("serving TLS as switchboard.localhost, and nothing else", output, StringComparison.Ordinal);
        Assert.Contains("does not trust it", output, StringComparison.Ordinal);
        Assert.Contains("named by you; not the installed one", output, StringComparison.Ordinal);
        Assert.Equal(0, _account.Asked);
    }

    // The owner kept the trust limited to the one name, knowing what it costs: one browser goes by it and the
    // other passes it over. A person is told so wherever they are told about trust.
    [Fact]
    public async Task Show_and_trust_say_which_browser_goes_by_the_trust_and_which_keeps_its_warning()
    {
        var path = TheDashboards();

        var (_, shown, _) = await RunAsync("show", "--certificate", path);
        var (_, trusted, _) = await RunAsync("trust", "--certificate", path);
        var (_, after, _) = await RunAsync("show", "--certificate", path);

        Assert.All((string[])[shown, trusted, after], said =>
        {
            Assert.Contains("Safari goes by this account's trust", said, StringComparison.Ordinal);
            Assert.Contains("Chrome does not read a trust that is limited to one name", said, StringComparison.Ordinal);
        });
        Assert.Contains("trusts it, for TLS for switchboard.localhost only, and macOS accepts it", after, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_certificate_that_ran_out_is_still_shown_and_says_so_and_is_not_trusted_again()
    {
        using var old = Forged(madeAt: Now.AddDays(-400));
        var path = Kept(old);

        var (shownExit, shown, _) = await RunAsync("show", "--certificate", path);
        var (trustExit, _, error) = await RunAsync("trust", "--certificate", path);

        Assert.Equal(0, shownExit);
        Assert.Contains("It does not hold now", shown, StringComparison.Ordinal);
        Assert.Contains("A browser refuses it whatever this account trusts", shown, StringComparison.Ordinal);
        Assert.Equal(2, trustExit);
        Assert.Contains("It does not hold now", error, StringComparison.Ordinal);
        Assert.Equal(0, _account.Asked);
    }

    [Fact]
    public async Task Show_says_the_port_the_gateway_is_set_to()
    {
        _environment["Web__Port"] = "7791";

        var (_, output, _) = await RunAsync("show", "--certificate", TheDashboards());

        Assert.Contains("https://switchboard.localhost:7791", output, StringComparison.Ordinal);
    }

    // ---- trust -------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Trust_asks_for_exactly_this_certificate_for_the_one_name_and_reads_back_that_it_is_so()
    {
        var path = TheDashboards();

        var (exitCode, output, error) = await RunAsync("trust", "--certificate", path);

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        var asked = Assert.Single(_account.Trusted);
        Assert.Equal("switchboard.localhost", asked.Name);
        Assert.Equal(X509Certificate2.CreateFromPem(File.ReadAllText(path)).Thumbprint, asked.Thumbprint);
        Assert.Contains("macOS now asks for this account's password.", output, StringComparison.Ordinal);
        Assert.Contains("for TLS for switchboard.localhost and for nothing else", output, StringComparison.Ordinal);
        Assert.Contains("https://switchboard.localhost:7781", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Trusting_what_is_already_trusted_asks_for_nothing()
    {
        var path = TheDashboards();
        await RunAsync("trust", "--certificate", path);

        var (exitCode, output, _) = await RunAsync("trust", "--certificate", path);

        Assert.Equal(0, exitCode);
        Assert.Contains("already trusts it", output, StringComparison.Ordinal);
        Assert.Single(_account.Trusted);
    }

    // SECURITY INVARIANT: nothing is trusted that was not first held to the dashboard's scope. Each of these
    // is a certificate that would make this account trust more than the dashboard, and none of them reaches
    // the account's trust settings.
    [Theory]
    [InlineData("an authority")]
    [InlineData("localhost")]
    [InlineData("one name more")]
    [InlineData("two years")]
    [InlineData("the daemon's")]
    [InlineData("for signing code")]
    public async Task A_certificate_wider_than_the_dashboards_scope_is_refused_before_anything_is_asked(string kind)
    {
        using var wider = kind switch
        {
            "an authority" => Forged(authority: true),
            "localhost" => Forged(names: ["localhost"]),
            "one name more" => Forged(names: ["switchboard.localhost", "example.com"]),
            "two years" => Forged(lifetime: TimeSpan.FromDays(730)),
            "the daemon's" => TransportIdentity.Make(CertificateScope.Daemon, Now).Certificate(),
            _ => Forged(purposes: [CertificateScope.ServerAuthentication, "1.3.6.1.5.5.7.3.3"]),
        };

        var (exitCode, output, error) = await RunAsync("trust", "--certificate", Kept(wider));

        Assert.Equal(2, exitCode);
        Assert.Contains("is not one this command acts on", error, StringComparison.Ordinal);
        Assert.DoesNotContain("macOS now asks", output, StringComparison.Ordinal);
        Assert.Empty(_account.Trusted);
        Assert.Equal(0, _account.Asked);
    }

    // SECURITY INVARIANT: a file is an opponent's until it is a regular file with one name that only its owner
    // may write. A link can be pointed elsewhere after it was looked at, and a file others may write can be
    // replaced by them.
    [Theory]
    [InlineData("a link")]
    [InlineData("another name")]
    [InlineData("others may write")]
    [InlineData("missing")]
    [InlineData("not a certificate")]
    public async Task A_file_that_someone_else_could_have_put_there_is_refused_before_anything_is_asked(string kind)
    {
        var good = TheDashboards();
        var path = Path.Combine(_directory, "named.pem");
        switch (kind)
        {
            case "a link":
                File.CreateSymbolicLink(path, good);
                break;
            case "another name":
                Assert.Equal(0, AnotherName(good, path));
                break;
            case "others may write":
                File.Copy(good, path);
                SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherRead);
                break;
            case "not a certificate":
                File.WriteAllText(path, "-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----\n");
                break;
        }

        var (exitCode, _, error) = await RunAsync("trust", "--certificate", path);

        Assert.Equal(2, exitCode);
        Assert.NotEmpty(error);
        Assert.Empty(_account.Trusted);
        Assert.Equal(0, _account.Asked);
    }

    // The installed command is told where the certificate is, and that one has to be root's: the installer
    // made it. A file of this account's own at that place is not it.
    [Fact]
    public async Task The_installed_certificate_has_to_be_roots()
    {
        _environment["SWITCHBOARD_DASHBOARD_CERTIFICATE"] = TheDashboards();

        var (exitCode, _, error) = await RunAsync("trust");

        Assert.Equal(2, exitCode);
        Assert.Contains("is not root's: it is not the certificate the installer made", error, StringComparison.Ordinal);
        Assert.Empty(_account.Trusted);
    }

    [Fact]
    public async Task With_no_certificate_named_and_none_installed_there_is_nothing_to_trust()
    {
        var (exitCode, _, error) = await RunAsync("trust");

        Assert.Equal(2, exitCode);
        Assert.Contains("No certificate was named", error, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: these words change the trust settings of whoever runs them. Run through sudo they
    // would change another account's, the service's or root's, so they refuse.
    [Fact]
    public async Task Run_through_sudo_it_refuses_because_it_is_for_the_persons_own_account()
    {
        _environment["SUDO_USER"] = "someone";

        var (exitCode, _, error) = await RunAsync("trust", "--certificate", TheDashboards());

        Assert.Equal(2, exitCode);
        Assert.Contains("without sudo", error, StringComparison.Ordinal);
        Assert.Empty(_account.Trusted);
    }

    [Fact]
    public async Task When_macos_refuses_nothing_is_said_to_be_trusted()
    {
        _account.Refuses = -128;

        var (exitCode, output, error) = await RunAsync("trust", "--certificate", TheDashboards());

        Assert.Equal(2, exitCode);
        Assert.Contains("It was not trusted", error, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", error, StringComparison.Ordinal);
        Assert.DoesNotContain("This account trusts", output, StringComparison.Ordinal);
    }

    // Done means observed: the account's settings are read back, and the call's own answer is not believed.
    [Fact]
    public async Task When_macos_says_done_and_the_settings_do_not_show_it_the_command_does_not_say_trusted()
    {
        _account.SaysDoneAndDoesNothing = true;

        var (exitCode, output, error) = await RunAsync("trust", "--certificate", TheDashboards());

        Assert.Equal(2, exitCode);
        Assert.Contains("do not show it", error, StringComparison.Ordinal);
        Assert.DoesNotContain("This account trusts", output, StringComparison.Ordinal);
    }

    // What macOS answers when it is asked is what a browser will find. A trust that is written and that macOS
    // passes over is not reported as trust.
    [Fact]
    public async Task When_the_trust_is_written_and_macos_does_not_accept_the_certificate_the_command_does_not_say_trusted()
    {
        _account.NotAcceptedBecause = "the reason macOS gave";

        var (exitCode, output, error) = await RunAsync("trust", "--certificate", TheDashboards());
        var (_, shown, _) = await RunAsync("show", "--certificate", Path.Combine(_directory, "certificate.pem"));

        Assert.Equal(2, exitCode);
        Assert.Contains("macOS does not accept the certificate: the reason macOS gave", error, StringComparison.Ordinal);
        Assert.Contains("'switchboard platform dashboard untrust' removes it", error, StringComparison.Ordinal);
        Assert.DoesNotContain("This account trusts", output, StringComparison.Ordinal);
        Assert.Contains("macOS does not accept the certificate: the reason macOS gave", shown, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Settings_that_could_not_be_read_are_not_written_over()
    {
        _account.Unreadable = true;

        var (exitCode, _, error) = await RunAsync("trust", "--certificate", TheDashboards());

        Assert.Equal(2, exitCode);
        Assert.Contains("could not be read, so nothing was changed", error, StringComparison.Ordinal);
        Assert.Equal(0, _account.Asked);
    }

    [Fact]
    public async Task Settings_this_command_did_not_write_are_not_written_over()
    {
        _account.Otherwise = true;

        var (exitCode, _, error) = await RunAsync("trust", "--certificate", TheDashboards());

        Assert.Equal(2, exitCode);
        Assert.Contains("did not write", error, StringComparison.Ordinal);
        Assert.Empty(_account.Trusted);
    }

    // ---- untrust -----------------------------------------------------------------------------------------------

    [Fact]
    public async Task Untrust_removes_what_trust_added_and_only_when_there_is_something_to_remove()
    {
        var path = TheDashboards();

        var (nothing, said, _) = await RunAsync("untrust", "--certificate", path);
        await RunAsync("trust", "--certificate", path);
        var (removed, output, _) = await RunAsync("untrust", "--certificate", path);
        var (_, shown, _) = await RunAsync("show", "--certificate", path);

        Assert.Equal(0, nothing);
        Assert.Contains("Nothing to remove", said, StringComparison.Ordinal);
        Assert.Equal(0, removed);
        Assert.Contains("no longer trusts", output, StringComparison.Ordinal);
        Assert.Equal(1, _account.Removed);
        Assert.Contains("does not trust it", shown, StringComparison.Ordinal);
    }

    // Taking trust away is safe for any certificate, so nothing is asked of it but that it is one. A person
    // must always be able to remove what they once trusted: after it ran out, after its file changed hands,
    // and when it is not the kind of certificate this command would trust today.
    [Theory]
    [InlineData("ran out")]
    [InlineData("others may write the file")]
    [InlineData("reached through a link")]
    [InlineData("wider than the scope")]
    [InlineData("has another name")]
    public async Task Untrust_removes_trust_for_a_certificate_this_command_would_no_longer_trust(string kind)
    {
        using var certificate = kind switch
        {
            "ran out" => Forged(madeAt: Now.AddDays(-400)),
            "wider than the scope" => Forged(names: ["switchboard.localhost", "example.com"]),
            _ => Forged(),
        };
        var path = Kept(certificate);
        switch (kind)
        {
            case "others may write the file":
                SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite | UnixFileMode.OtherRead);
                break;
            case "reached through a link":
                File.CreateSymbolicLink(Path.Combine(_directory, "link.pem"), path);
                path = Path.Combine(_directory, "link.pem");
                break;
            case "has another name":
                Assert.Equal(0, AnotherName(path, Path.Combine(_directory, "again.pem")));
                break;
        }

        _account.Holds(certificate);

        var (refused, _, _) = await RunAsync("trust", "--certificate", path);
        var (exitCode, output, error) = await RunAsync("untrust", "--certificate", path);

        Assert.True(kind == "wider than the scope" ? refused == 2 : refused is 0 or 2);
        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Contains("no longer trusts", output, StringComparison.Ordinal);
        Assert.Equal(1, _account.Removed);
        Assert.Empty(_account.Trusted);
    }

    // After the installer made the dashboard's certificate again, an account that trusted the old one still
    // does. The installer keeps that one beside the new, and untrust takes both away. A certificate the person
    // named is another matter: nothing beside it is touched.
    [Fact]
    public async Task Untrust_of_the_installed_certificate_also_removes_trust_for_the_one_it_replaced()
    {
        using var before = Forged(madeAt: Now.AddDays(-340));
        using var now = Forged();
        var installed = Kept(now, "dashboard.crt");
        Kept(before, "dashboard.previous.crt");
        _account.Holds(before);
        _account.Holds(now);

        var (named, _, _) = await RunAsync("untrust", "--certificate", installed);
        Assert.Equal(0, named);
        Assert.Equal(1, _account.Removed);
        Assert.Equal(AccountTrustState.Trusted, _account.StateOf(before, CertificateScope.DashboardName));

        // As the installed command is told where it is. A test's file is this account's and not root's, which
        // is all that trusting would refuse it for; taking trust away asks nothing of the file.
        _account.Holds(now);
        _environment["SWITCHBOARD_DASHBOARD_CERTIFICATE"] = installed;
        var (exitCode, output, error) = await RunAsync("untrust");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Contains("nor the one before it", output, StringComparison.Ordinal);
        Assert.Equal(3, _account.Removed);
        Assert.Equal(AccountTrustState.NotTrusted, _account.StateOf(before, CertificateScope.DashboardName));
        Assert.Equal(AccountTrustState.NotTrusted, _account.StateOf(now, CertificateScope.DashboardName));
    }

    [Fact]
    public async Task Untrust_through_sudo_refuses_because_the_account_would_be_another()
    {
        _environment["SUDO_USER"] = "someone";
        var path = TheDashboards();

        var (exitCode, _, error) = await RunAsync("untrust", "--certificate", path);

        Assert.Equal(2, exitCode);
        Assert.Contains("without sudo", error, StringComparison.Ordinal);
        Assert.Equal(0, _account.Asked);
    }

    [Fact]
    public async Task Untrust_of_what_is_no_certificate_says_so()
    {
        var path = Path.Combine(_directory, "nonsense.pem");
        File.WriteAllText(path, "nothing of the kind");

        var (exitCode, _, error) = await RunAsync("untrust", "--certificate", path);

        Assert.Equal(2, exitCode);
        Assert.Contains("could not be read as a certificate", error, StringComparison.Ordinal);
    }

    // ---- the call into macOS, where it only reads ----------------------------------------------------------------

    // SECURITY INVARIANT: the one trust setting this program ever writes is for TLS, for the one name, as a root
    // for itself, and says nothing else. It is read here from what would be handed to macOS. It names no use
    // of the key: that limit is the certificate's own, and said here it makes macOS pass the setting over.
    [Fact]
    public void The_one_setting_ever_written_says_exactly_these_three_things()
    {
        var (name, result, policy, isForTls, says) = MacOSAccountTrust.Read(CertificateScope.DashboardName);

        Assert.Equal("switchboard.localhost", name);
        Assert.Equal(1, result);
        Assert.Equal("1.2.840.113635.100.1.3", policy);
        Assert.True(isForTls);
        Assert.Equal(["kSecTrustSettingsPolicy", "kSecTrustSettingsPolicyString", "kSecTrustSettingsResult"], says.Order(StringComparer.Ordinal));
    }

    // SECURITY INVARIANT: the trust settings this program reads and writes are the account's own. The
    // administrator's and the system's have other numbers, and no call here is given one.
    [Fact]
    public void Every_call_about_trust_settings_names_the_accounts_own_and_no_other()
    {
        var source = File.ReadAllText(Path.Combine(
            SwitchBoard.CodeGen.GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory), "src", "executables", "SwitchBoard.Cli", "MacOS", "MacOSAccountTrust.cs"));
        var calls = System.Text.RegularExpressions.Regex.Matches(source, @"(?<!partial int )SecTrustSettings(?:Set|Remove|Copy)TrustSettings\((?<arguments>[^)]*)\)");

        Assert.Equal(0, MacOSAccountTrust.AccountDomain);
        Assert.Equal(3, calls.Count);
        Assert.All(calls, call => Assert.Equal("AccountDomain", call.Groups["arguments"].Value.Split(',')[1].Trim()));
    }

    [Fact]
    public void A_certificate_nobody_trusted_is_not_accepted_by_macos_and_macos_says_why()
    {
        using var fresh = TransportIdentity.Make(CertificateScope.Dashboard, DateTimeOffset.UtcNow).Certificate();
        var account = new MacOSAccountTrust();

        Assert.False(account.Accepts(fresh, CertificateScope.DashboardName, out var why));
        Assert.False(string.IsNullOrWhiteSpace(why));
        Assert.False(account.Accepts(fresh, "localhost", out _));
    }

    [Fact]
    public void A_certificate_nobody_trusted_is_read_from_macos_as_not_trusted()
    {
        using var fresh = TransportIdentity.Make(CertificateScope.Dashboard, DateTimeOffset.UtcNow).Certificate();
        var account = new MacOSAccountTrust();

        Assert.Equal(AccountTrustState.NotTrusted, account.StateOf(fresh, CertificateScope.DashboardName));
        Assert.Contains("-25300", account.Describe(MacOSAccountTrust.NotFound), StringComparison.Ordinal);
    }

    [Fact]
    public void What_is_said_of_a_file_is_said_of_what_was_opened_and_a_link_is_not_followed()
    {
        var file = Path.Combine(_directory, "facts");
        File.WriteAllText(file, "what it holds");
        SetMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        var link = Path.Combine(_directory, "facts-link");
        File.CreateSymbolicLink(link, file);

        var facts = FileFacts.Read(file, 1024, throughLinks: false, out var content);
        Assert.True(facts is { Exists: true, IsLink: false, IsRegularFile: true, OthersMayWrite: false, Links: 1, Size: 13 });
        Assert.Equal("what it holds", System.Text.Encoding.UTF8.GetString(content));
        Assert.Equal(FileFacts.CurrentAccount, facts.Owner);
        Assert.NotEqual(0u, FileFacts.CurrentAccount);

        // A link is said to be one and nothing is read through it, unless the caller asked for that.
        Assert.True(FileFacts.Read(link, 1024, throughLinks: false, out var unread) is { Exists: true, IsLink: true, IsRegularFile: false });
        Assert.Empty(unread);
        Assert.True(FileFacts.Read(link, 1024, throughLinks: true, out var through) is { IsLink: false, IsRegularFile: true });
        Assert.Equal(13, through.Length);

        Assert.True(FileFacts.Read("/", 1024, throughLinks: false, out _) is { Exists: true, IsRegularFile: false, Owner: 0 });
        Assert.False(FileFacts.Read(Path.Combine(_directory, "nothing-here"), 1024, throughLinks: false, out _).Exists);

        // Larger than asked for: said, and not read.
        Assert.True(FileFacts.Read(file, 5, throughLinks: false, out var large) is { Size: 13 });
        Assert.Empty(large);

        Assert.Equal(0, AnotherName(file, Path.Combine(_directory, "facts-again")));
        SetMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherWrite);
        Assert.True(FileFacts.Read(file, 1024, throughLinks: false, out _) is { Links: 2, OthersMayWrite: true });
    }

    // ---- the pieces --------------------------------------------------------------------------------------------

    private static void SetMode(string path, UnixFileMode mode)
    {
        File.SetUnixFileMode(path, mode);
    }

    // A second name for the same file. The base class library makes links that point, and not this kind.
    [System.Runtime.InteropServices.DllImport(SystemLibrary.Path, EntryPoint = "link")]
    private static extern int AnotherName(string existing, string added);

    private static X509Certificate2 Forged(bool authority = false, string[]? names = null, TimeSpan? lifetime = null, string[]? purposes = null, DateTimeOffset? madeAt = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=SwitchBoard dashboard", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(authority, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var named = new OidCollection();
        foreach (var purpose in purposes ?? [CertificateScope.ServerAuthentication])
        {
            named.Add(new Oid(purpose));
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(named, false));
        var alternative = new SubjectAlternativeNameBuilder();
        foreach (var name in names ?? [CertificateScope.DashboardName])
        {
            alternative.AddDnsName(name);
        }

        request.CertificateExtensions.Add(alternative.Build());
        var from = (madeAt ?? Now) - CertificateScope.Slack;
        return request.CreateSelfSigned(from, from + (lifetime ?? CertificateScope.Dashboard.Lifetime));
    }

    private sealed class At(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>An account's trust settings, kept in memory, which say what was asked of them.</summary>
    private sealed class Account : IAccountTrust
    {
        private readonly HashSet<string> _trusts = new(StringComparer.Ordinal);

        public List<(string Thumbprint, string Name)> Trusted { get; } = [];

        public int Removed { get; private set; }

        /// <summary>How often anything was asked that would change the account.</summary>
        public int Asked => Trusted.Count + Removed;

        public int Refuses { get; set; }

        public bool SaysDoneAndDoesNothing { get; set; }

        public bool Otherwise { get; set; }

        public bool Unreadable { get; set; }

        /// <summary>Why macOS does not take the certificate although the trust is written. Null: it takes it.</summary>
        public string? NotAcceptedBecause { get; set; }

        /// <summary>Puts a certificate among those the account trusts, as if it had been trusted some time ago.</summary>
        public void Holds(X509Certificate2 certificate) => _trusts.Add(certificate.Thumbprint);

        public AccountTrustState StateOf(X509Certificate2 certificate, string name) =>
            Unreadable ? AccountTrustState.Unreadable
            : Otherwise ? AccountTrustState.TrustedOtherwise
            : _trusts.Contains(certificate.Thumbprint) ? AccountTrustState.Trusted
            : AccountTrustState.NotTrusted;

        public bool Accepts(X509Certificate2 certificate, string name, out string? why)
        {
            why = _trusts.Contains(certificate.Thumbprint) ? NotAcceptedBecause : "it is not trusted";
            return why is null;
        }

        public int Trust(X509Certificate2 certificate, string name)
        {
            if (Refuses != 0)
            {
                return Refuses;
            }

            Trusted.Add((certificate.Thumbprint, name));
            if (!SaysDoneAndDoesNothing)
            {
                _trusts.Add(certificate.Thumbprint);
            }

            return 0;
        }

        public int Remove(X509Certificate2 certificate)
        {
            Removed++;
            _trusts.Remove(certificate.Thumbprint);
            return 0;
        }

        public string Describe(int status) => $"status {status}";
    }
}
