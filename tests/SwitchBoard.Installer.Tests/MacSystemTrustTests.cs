using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Installer.Tls;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
public sealed class MacSystemTrustTests
{
    private const string Fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string Other = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
    private const string Keychain = "/Library/Keychains/System.keychain";
    private const string Pem = "/fixture/ca.pem";
    private const string Denied = "SecTrustSettingsSetTrustSettings: Unable to obtain authorization for this operation.";

    [Fact]
    public void CountsOnlyCompleteSha256FieldsRegardlessOfHexCase()
    {
        var unrelated = $"SHA-256 hash: {Other}\nSHA-1 hash: {new string('0', 40)}\n    \"labl\"<blob>=\"{Fingerprint}\"\n";
        var lower = $"SHA-256 hash: {Fingerprint}\n";
        var upper = $"SHA-256 hash: {Fingerprint.ToUpperInvariant()}\r\n";
        Assert.Equal(0, MacSystem.ScopedTrust.CountMatches("", Fingerprint));
        Assert.Equal(0, MacSystem.ScopedTrust.CountMatches(unrelated, Fingerprint));
        Assert.Equal(1, MacSystem.ScopedTrust.CountMatches(lower, Fingerprint));
        Assert.Equal(1, MacSystem.ScopedTrust.CountMatches(unrelated + upper, Fingerprint));
        Assert.Equal(2, MacSystem.ScopedTrust.CountMatches(upper + lower, Fingerprint));
    }

    [Fact]
    public void MalformedFingerprintsCannotAuthorizeDeletionOrProveAbsence()
    {
        var trust = new MacSystem.ScopedTrust(Pem, _ => throw new InvalidOperationException(), () => false);
        foreach (var invalid in new[] { Fingerprint[..63], Fingerprint + "a", Fingerprint[..63] + "g" })
        {
            Assert.Throws<IOException>(() => trust.Remove(invalid));
            Assert.Throws<IOException>(() => MacSystem.ScopedTrust.CountMatches($"SHA-256 hash: {invalid}", Fingerprint));
        }

        Assert.Throws<IOException>(() => MacSystem.ScopedTrust.CountMatches("unexpected output", Fingerprint));
    }

    [Fact]
    public void OnlyAuthorizationDenialGivesConsoleInstructionsAndNeverEchoesDiagnostics()
    {
        const string message = "macOS denied admin trust authorization (omit --trust-system-ca for headless install and run 'switchboard trust-ca' in a desktop session).";
        Assert.Equal(message, MacSystem.ScopedTrust.AddFailure(1, Denied).Message);
        Assert.Equal(message, MacSystem.ScopedTrust.AddFailure(1, Denied.ToUpperInvariant()).Message);
        Assert.Equal("security add-trusted-cert failed with exit code 7.",
            MacSystem.ScopedTrust.AddFailure(7, "unrelated sensitive diagnostic").Message);
    }

    [Fact]
    public void DeniedAddRemovesPartialInsertionByExactDigestAndReadsBackBothStores()
    {
        var calls = new List<string[]>();
        var results = new Queue<(int ExitCode, string Output, string Error)>(
        [
            (1, "", Denied),
            (1, "", "already absent"),
            (0, $"SHA-256 hash: {Other}\nSHA-256 hash: {Fingerprint.ToUpperInvariant()}", ""),
            (0, "", ""),
            (0, $"SHA-256 hash: {Other}", ""),
        ]);
        var adminChecked = false;
        var trust = new MacSystem.ScopedTrust(Pem, arguments =>
        {
            calls.Add(arguments);
            return results.Dequeue();
        }, () =>
        {
            adminChecked = true;
            return false;
        });

        var failure = Assert.Throws<IOException>(() => trust.Install(Fingerprint));
        Assert.Equal(MacSystem.ScopedTrust.AddFailure(1, Denied).Message, failure.Message);
        Assert.True(adminChecked);
        Assert.Collection(calls,
            add => Assert.Equal(new[] { "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-s",
                "switchboard.localhost", "-k", Keychain, Pem }, add),
            remove => Assert.Equal(new[] { "remove-trusted-cert", "-d", Pem }, remove),
            find => Assert.Equal(new[] { "find-certificate", "-a", "-Z", Keychain }, find),
            delete => Assert.Equal(new[] { "delete-certificate", "-Z", Fingerprint, Keychain }, delete),
            verify => Assert.Equal(new[] { "find-certificate", "-a", "-Z", Keychain }, verify));
    }

    [Fact]
    public void FailedCleanupReportsBothFailuresWithoutEchoingUtilityOutput()
    {
        var trust = new MacSystem.ScopedTrust(Pem, args => args[0] switch
        {
            "add-trusted-cert" => (7, "", "sensitive diagnostic"),
            "remove-trusted-cert" => (1, "", "sensitive diagnostic"),
            "find-certificate" => (1, "", "sensitive diagnostic"),
            _ => throw new InvalidOperationException(),
        }, () => false);
        var failure = Assert.Throws<IOException>(() => trust.Install(Fingerprint));
        Assert.Equal("security add-trusted-cert failed with exit code 7. Could not verify CA cleanup. Check admin trust and System.keychain.",
            failure.Message);
    }

    [Fact]
    public void AlreadyAbsentTrustIsAcceptedOnlyAfterBothChecksAndNeverDeletesAnotherCertificate()
    {
        var trust = new MacSystem.ScopedTrust(Pem, args => args[0] switch
        {
            "remove-trusted-cert" => (1, "", ""),
            "find-certificate" => (0, $"SHA-256 hash: {Other}", ""),
            _ => throw new InvalidOperationException(),
        }, () => false);
        trust.Remove(Fingerprint);
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    [InlineData(false, 0)]
    public void RemovalFailsForRemainingTrustFailedInspectionOrRemainingCertificate(bool adminTrust, int findExit)
    {
        var trust = new MacSystem.ScopedTrust(Pem, args => args[0] switch
        {
            "remove-trusted-cert" => (0, "", ""),
            "find-certificate" => (findExit, $"SHA-256 hash: {Fingerprint}", ""),
            "delete-certificate" when !adminTrust && findExit == 0 => (0, "", ""),
            _ => throw new InvalidOperationException(),
        }, () => adminTrust);
        Assert.Throws<IOException>(() => trust.Remove(Fingerprint));
    }

    [Theory]
    [InlineData(true, false, null, false)]
    [InlineData(true, false, false, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, true, null, true)]
    [InlineData(true, true, false, true)]
    [InlineData(true, true, true, true)]
    [InlineData(false, false, null, false)]
    [InlineData(false, false, false, false)]
    [InlineData(false, false, true, true)]
    [InlineData(false, true, null, true)]
    [InlineData(false, true, false, true)]
    [InlineData(false, true, true, true)]
    public void OnlyExplicitOptInOrPreviouslyTrustedUpgradeAndRepairInstallSystemTrust(
        bool installing, bool trustSystemCa, bool? wasTrusted, bool expectedLive)
    {
        var prior = wasTrusted is { } trusted
            ? new CaTrustRecord(1, Fingerprint, "ssl", "switchboard.localhost", trusted, new FixedTimeProvider().GetUtcNow())
            : null;
        Assert.Equal(expectedLive, InstallerTls.ShouldInstallTrust(false, trustSystemCa, installing, prior));
        Assert.False(InstallerTls.ShouldInstallTrust(true, trustSystemCa, installing, prior));
    }

    [Theory]
    [InlineData(false, null, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, null, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public void RollbackRemovesSystemTrustOnlyWhenCurrentOperationNewlyOptedIn(
        bool trustSystemCa, bool? wasTrusted, bool expectedRollback)
    {
        var prior = wasTrusted is { } trusted
            ? new CaTrustRecord(1, Fingerprint, "ssl", "switchboard.localhost", trusted, new FixedTimeProvider().GetUtcNow())
            : null;
        Assert.Equal(expectedRollback, InstallerTls.ShouldRollbackNewTrust(false, trustSystemCa, prior));
        Assert.False(InstallerTls.ShouldRollbackNewTrust(true, trustSystemCa, prior));
    }
}
