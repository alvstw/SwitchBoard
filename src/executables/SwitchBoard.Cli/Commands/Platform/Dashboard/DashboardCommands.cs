using System.CommandLine;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Cli.MacOS;
using SwitchBoard.Output;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli.Commands.Platform.Dashboard;

/// <summary>
/// The words by which a person lets their own account trust the dashboard's certificate. They run as the
/// person who typed them, open no store and no bus, and change nothing but that account's own trust settings.
/// </summary>
internal static class DashboardCommands
{
    /// <summary>Where the installed command is told the web gateway's certificate is.</summary>
    public const string CertificateVariable = "SWITCHBOARD_DASHBOARD_CERTIFICATE";

    /// <summary>The port the dashboard is served on, when nothing says otherwise.</summary>
    public const int DefaultPort = 7781;

    /// <summary>
    /// The name of the certificate the installer last replaced, kept beside the installed one for one
    /// purpose: so that an account which trusted it can still take that trust away.
    /// </summary>
    public const string PreviousCertificateName = "dashboard.previous.crt";

    private const string PortVariable = "Web__Port";
    private const uint Root = 0;

    /// <param name="trust">The trust settings of the account that runs the command.</param>
    /// <param name="time">The clock a certificate's dates are held to.</param>
    /// <param name="environment">How the program's environment is read. A test supplies its own.</param>
    public static Command Create(IAccountTrust trust, TimeProvider time, Func<string, string?> environment)
    {
        var certificate = new Option<FileInfo?>("--certificate")
        {
            Description = "The dashboard's certificate, when it is not the installed one: for a trial, or when running from source.",
            Recursive = true,
        };

        var dashboard = new Command("dashboard", "The dashboard's address and certificate, and whether your account trusts it.");
        dashboard.Options.Add(certificate);
        dashboard.Subcommands.Add(Word("show", "Show the dashboard's address and certificate, and whether this account trusts it.", certificate, Reading.ToShow, (output, error, found) => Show(output, found, trust)));
        dashboard.Subcommands.Add(Word("trust", "Let this account trust the dashboard's certificate: for TLS, for its one name, and for nothing else.", certificate, Reading.ToTrust, (output, error, found) => Trust(output, error, found, trust)));
        dashboard.Subcommands.Add(Word("untrust", "Remove the dashboard's certificate from this account's trust settings.", certificate, Reading.ToRemove, (output, error, found) => Untrust(output, error, found, trust)));
        return dashboard;

        Command Word(string name, string description, Option<FileInfo?> named, Reading reading, Func<IOutput, IOutput, Found, int> act)
        {
            var word = new Command(name, description);
            word.SetAction(parseResult =>
            {
                var output = CliOutput.For(parseResult.InvocationConfiguration.Output);
                var error = CliOutput.For(parseResult.InvocationConfiguration.Error);
                return Find(parseResult.GetValue(named), time.GetUtcNow(), environment, reading) is { } found
                    ? found.Refusals.Count == 0 ? act(output, error, found with { Address = AddressFrom(environment) }) : Refuse(error, found)
                    : Refuse(error, "No certificate was named. An installed 'switchboard' knows where the dashboard's is; from source, name one with --certificate.");
            });
            return word;
        }
    }

    /// <summary>What a certificate is read for, which is how much is asked of it and of its file.</summary>
    private enum Reading
    {
        /// <summary>Everything: the file, the scope, and that it holds today.</summary>
        ToTrust = 0,

        /// <summary>The file and the scope. One that has run out is still shown, and says so.</summary>
        ToShow = 1,

        /// <summary>Only that it is a certificate. Taking trust away is safe for any, from anywhere.</summary>
        ToRemove = 2,
    }

    /// <summary>The certificate at a path, with everything that keeps this command from acting on it.</summary>
    private sealed record Found(string Path, bool Installed, X509Certificate2? Certificate, IReadOnlyList<string> Refusals)
    {
        public string Address { get; init; } = string.Empty;

        /// <summary>That the certificate does not hold today, in words, when it does not.</summary>
        public string? NotHolding { get; init; }
    }

    // SECURITY INVARIANT: nothing is trusted that was not first held to the dashboard's scope, and nothing is
    // read as a certificate that someone else could have put there. A file is opened once and asked about
    // through what was opened, so that what is checked is what is read whatever happens to the path. It is an
    // opponent's until it is a regular file with one name, that only its owner may write, whose owner is root,
    // or, for a file the person named themselves, root or that person. A certificate is an opponent's until it
    // is a leaf for the one name, for serving, with a key that signs, for no longer than a year.
    private static Found? Find(FileInfo? named, DateTimeOffset now, Func<string, string?> environment, Reading reading)
    {
        var installed = named is null;
        var path = named?.FullName ?? environment(CertificateVariable);
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        // Under sudo the account whose trust would change is root's, not the person's: wrong for every word.
        var refusals = new List<string>();
        if (!string.IsNullOrEmpty(environment("SUDO_USER")) || FileFacts.CurrentAccount == Root)
        {
            refusals.Add("This is for your own account. Run it as yourself, without sudo: it changes the trust settings of whoever runs it.");
        }

        FileFacts facts;
        byte[] content;
        try
        {
            facts = FileFacts.Read(path, (int)Serving.LargestIdentityFileBytes, throughLinks: reading == Reading.ToRemove, out content);
        }
        catch (IOException unopened)
        {
            return new Found(path, installed, null, [.. refusals, unopened.Message]);
        }

        if (!facts.Exists)
        {
            return new Found(path, installed, null, [.. refusals, $"There is no certificate at {path}."]);
        }

        if (facts.IsLink || !facts.IsRegularFile)
        {
            refusals.Add($"{path} is a link, or is not a file.");
        }
        else if (facts.Size > Serving.LargestIdentityFileBytes)
        {
            refusals.Add($"{path} is too large to be a certificate.");
        }

        if (reading != Reading.ToRemove)
        {
            if (facts.Exists && !facts.IsLink && facts.Links != 1)
            {
                refusals.Add($"{path} has another name somewhere.");
            }

            if (facts.OthersMayWrite)
            {
                refusals.Add($"{path} can be written by more than its owner.");
            }

            if (!facts.IsLink && facts.Owner != Root && (installed || facts.Owner != FileFacts.CurrentAccount))
            {
                refusals.Add(installed
                    ? $"{path} is not root's: it is not the certificate the installer made."
                    : $"{path} is neither root's nor yours.");
            }
        }

        if (refusals.Count > 0)
        {
            return new Found(path, installed, null, refusals);
        }

        X509Certificate2 certificate;
        try
        {
            certificate = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(content));
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or ArgumentException)
        {
            return new Found(path, installed, null, [$"{path} could not be read as a certificate."]);
        }

        var lapse = CertificateScope.NotHolding(certificate, now);
        return reading switch
        {
            Reading.ToRemove => new Found(path, installed, certificate, []),
            Reading.ToShow => new Found(path, installed, certificate, [.. CertificateScope.Dashboard.Wider(certificate)]) { NotHolding = lapse },
            _ => new Found(path, installed, certificate, [.. CertificateScope.Dashboard.Violations(certificate, now)]),
        };
    }

    // Safari goes by what macOS says. Chrome reads the same settings and passes over any that is limited to one
    // name, so there the warning stays, and the key is what a person compares it by.
    private const string WhatBrowsersDo =
        "Safari goes by this account's trust. Chrome does not read a trust that is limited to one name: it keeps its warning, and shows this key";

    private static int Show(IOutput output, Found found, IAccountTrust trust)
    {
        var certificate = found.Certificate!;
        var state = trust.StateOf(certificate, CertificateScope.DashboardName);
        var why = (string?)null;
        var accepted = state == AccountTrustState.Trusted && trust.Accepts(certificate, CertificateScope.DashboardName, out why);
        output.Fields(
            ("Address", found.Address),
            ("Certificate", found.Installed ? found.Path : $"{found.Path} (named by you; not the installed one)"),
            ("Its key", ServerPin.Of(certificate).ToString()),
            ("Holds until", found.NotHolding is null ? Instant(certificate.NotAfter) : $"{Instant(certificate.NotAfter)}. {found.NotHolding} A browser refuses it whatever this account trusts"),
            ("It is", $"a leaf for {CertificateScope.DashboardName}, for serving TLS, and nothing else"),
            ("This account", state switch
            {
                AccountTrustState.Trusted when accepted => $"trusts it, for TLS for {CertificateScope.DashboardName} only, and macOS accepts it under that name",
                AccountTrustState.Trusted => $"has the trust this command writes, and macOS does not accept the certificate all the same: {why}",
                AccountTrustState.NotTrusted => "does not trust it; a browser will show a warning. 'switchboard platform dashboard trust' adds it",
                AccountTrustState.TrustedOtherwise => "has trust settings for it that this command did not write. 'untrust' removes them",
                _ => "has trust settings that could not be read",
            }),
            ("Browsers", WhatBrowsersDo));
        return CliHost.Success;
    }

    private static int Trust(IOutput output, IOutput error, Found found, IAccountTrust trust)
    {
        var certificate = found.Certificate!;
        switch (trust.StateOf(certificate, CertificateScope.DashboardName))
        {
            case AccountTrustState.Trusted:
                output.Line($"This account already trusts it, for TLS for {CertificateScope.DashboardName} only.");
                return CliHost.Success;
            case AccountTrustState.TrustedOtherwise:
                error.Error("This account has trust settings for this certificate that this command did not write. Remove them first with 'switchboard platform dashboard untrust'.");
                return CliHost.Refused;
            case AccountTrustState.Unreadable:
                // Writing over what could not be read would replace something nobody looked at.
                error.Error("This account's trust settings could not be read, so nothing was changed.");
                return CliHost.Refused;
        }

        output.Fields(
            ("Trusting", found.Installed ? found.Path : $"{found.Path} (named by you; not the installed one)"),
            ("Its key", ServerPin.Of(certificate).ToString()),
            ("For", $"TLS, for {CertificateScope.DashboardName}; this account only"),
            ("Until", Instant(certificate.NotAfter)));
        output.Line("macOS now asks for this account's password.");

        var status = trust.Trust(certificate, CertificateScope.DashboardName);
        if (status != MacOSAccountTrust.Done)
        {
            error.Error($"It was not trusted: {trust.Describe(status)}. Nothing was changed.");
            return CliHost.Refused;
        }

        // Done means observed, twice over: what the account's settings now hold is read back, and macOS is
        // asked whether it takes the certificate under that name, which is what a browser will find.
        if (trust.StateOf(certificate, CertificateScope.DashboardName) != AccountTrustState.Trusted)
        {
            error.Error("macOS took the request, and the account's trust settings do not show it. 'switchboard platform dashboard untrust' removes whatever was written.");
            return CliHost.Refused;
        }

        if (!trust.Accepts(certificate, CertificateScope.DashboardName, out var why))
        {
            error.Error($"The trust was written, and macOS does not accept the certificate all the same: {why}. 'switchboard platform dashboard untrust' removes what was written.");
            return CliHost.Refused;
        }

        output.Success($"This account trusts the dashboard's certificate, for TLS for {CertificateScope.DashboardName} and for nothing else, and macOS accepts it under that name.");
        output.Fields(("Open", found.Address), ("Browsers", WhatBrowsersDo));
        return CliHost.Success;
    }

    private static int Untrust(IOutput output, IOutput error, Found found, IAccountTrust trust)
    {
        // The installed certificate, and the one it replaced when the installer kept it: an account that
        // trusted the dashboard before its certificate was made again still trusts that one, and nothing
        // else would ever take it away.
        var removed = 0;
        foreach (var (certificate, which) in WithTheOneBefore(found))
        {
            using (certificate)
            {
                if (trust.StateOf(certificate, CertificateScope.DashboardName) == AccountTrustState.NotTrusted)
                {
                    continue;
                }

                var status = trust.Remove(certificate);
                if (status is not (MacOSAccountTrust.Done or MacOSAccountTrust.NotFound))
                {
                    error.Error($"{which} was not removed: {trust.Describe(status)}.");
                    return CliHost.Refused;
                }

                removed++;
            }
        }

        if (removed == 0)
        {
            output.Line("This account does not trust it. Nothing to remove.");
            return CliHost.Success;
        }

        output.Success(removed == 1
            ? "This account no longer trusts the dashboard's certificate."
            : "This account no longer trusts the dashboard's certificate, nor the one before it.");
        return CliHost.Success;
    }

    private static IEnumerable<(X509Certificate2 Certificate, string Which)> WithTheOneBefore(Found found)
    {
        yield return (found.Certificate!, "The dashboard's certificate");
        if (!found.Installed || Path.GetDirectoryName(found.Path) is not { } directory)
        {
            yield break;
        }

        X509Certificate2? before = null;
        try
        {
            var facts = FileFacts.Read(Path.Combine(directory, PreviousCertificateName), (int)Serving.LargestIdentityFileBytes, throughLinks: true, out var content);
            if (facts is { Exists: true, IsRegularFile: true } && content.Length > 0)
            {
                before = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(content));
            }
        }
        catch (Exception unreadable) when (unreadable is IOException or CryptographicException or ArgumentException)
        {
            // A file beside the certificate that is not one is nothing to remove trust for.
        }

        if (before is not null)
        {
            yield return (before, "The dashboard's certificate from before");
        }
    }

    private static int Refuse(IOutput error, Found found)
    {
        error.Error($"The certificate at {found.Path} is not one this command acts on:");
        foreach (var refusal in found.Refusals)
        {
            error.Line($"  {refusal}");
        }

        return CliHost.Refused;
    }

    private static int Refuse(IOutput error, string why)
    {
        error.Error(why);
        return CliHost.Refused;
    }

    private static string AddressFrom(Func<string, string?> environment) =>
        $"https://{CertificateScope.DashboardName}:{(int.TryParse(environment(PortVariable), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535 ? port : DefaultPort)}";

    private static string Instant(DateTime instant) =>
        instant.ToUniversalTime().ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture);
}
