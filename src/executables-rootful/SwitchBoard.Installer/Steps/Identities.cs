using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Output;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Steps;

/// <summary>
/// One of the two identities the installer makes on this Mac: whose it is, what its certificate may be, and
/// where its two files are and for whom. See local/design/transport.md.
/// </summary>
/// <param name="Name">The one word it is known by.</param>
/// <param name="Server">The program that serves with it.</param>
/// <param name="Possessive">Whose it is called, where a person reads it.</param>
/// <param name="Scope">What its certificate may be.</param>
/// <param name="Certificate">The certificate's file. Anyone may read it: it is what a client binds to.</param>
/// <param name="Key">The key's file, in a directory that only <paramref name="Group"/> can enter.</param>
/// <param name="Group">The group of the program that serves with it, and the only one that may read the key.</param>
/// <param name="Previous">Where the certificate that was last replaced is kept, when it is kept at all.</param>
internal sealed record Identity(string Name, string Server, string Possessive, CertificateScope Scope, string Certificate, string Key, string Group, string? Previous)
{
    public const int CertificateMode = 644;
    public const int KeyMode = 640;

    /// <summary>The daemon's. Nothing but SwitchBoard's own programs and a person's scripts bind to it, by its key.</summary>
    public static Identity OfDaemon(InstallContext context) => new(
        "daemon",
        "The daemon",
        "the daemon's",
        CertificateScope.Daemon,
        context.Layout.DaemonCertificate,
        context.Layout.DaemonKey,
        context.Settings.ServiceAccount,
        Previous: null);

    /// <summary>
    /// The web gateway's, which a browser sees. An account may have come to trust its certificate, so the one
    /// that is replaced is kept for that account to find.
    /// </summary>
    public static Identity OfDashboard(InstallContext context) => new(
        "dashboard",
        "The web gateway",
        "the dashboard's",
        CertificateScope.Dashboard,
        context.Layout.DashboardCertificate,
        context.Layout.DashboardKey,
        context.Settings.WebAccount,
        context.Layout.PreviousDashboardCertificate);

    public bool IsTheDashboards => Previous is not null;
}

/// <summary>What an identity's files were found to be.</summary>
/// <param name="Blocked">Why nothing can be done about it as it is. Null: something can.</param>
/// <param name="Absent">Neither file is there: it was never made.</param>
/// <param name="Remake">Why the key and the certificate have to be made again. Null: they may stay.</param>
/// <param name="Tidy">What is put right without making a new key, each in words.</param>
internal sealed record IdentityFacts(string? Blocked, bool Absent, string? Remake, IReadOnlyList<string> Tidy)
{
    public bool IsSound => Blocked is null && !Absent && Remake is null && Tidy.Count == 0;
}

/// <summary>When a certificate stops holding, and whether it already has.</summary>
internal sealed record Lapse(DateTimeOffset RunsOut, bool HasRunOut, int DaysLeft)
{
    public override string ToString() => HasRunOut
        ? $"ran out on {Identities.Instant(RunsOut)}"
        : $"runs out on {Identities.Instant(RunsOut)}, in {DaysLeft} day(s)";
}

/// <summary>Making, examining, and renewing the identities the daemon and the web gateway serve with.</summary>
internal static class Identities
{
    /// <summary>Whether an identity is as it has to be, and what is wrong with it when it is not. Changes nothing.</summary>
    public static IdentityFacts Examine(InstallContext context, Identity identity)
    {
        var system = context.System;
        string[] files = identity.Previous is { } replaced ? [identity.Certificate, identity.Key, replaced] : [identity.Certificate, identity.Key];
        foreach (var path in files)
        {
            // Never written through, and never read through: what is in the way is named, and left.
            if (system.Stat(path).Kind is PathKind.Directory or PathKind.SymbolicLink)
            {
                return new IdentityFacts($"{path} exists and is not a regular file.", false, null, []);
            }
        }

        var (certificate, key) = (system.Stat(identity.Certificate), system.Stat(identity.Key));
        if (!certificate.Exists && !key.Exists)
        {
            return new IdentityFacts(null, true, null, []);
        }

        var tidy = new List<string>();
        if (system.Stat(identity.Key + MacSystem.Unfinished).Exists)
        {
            // A key is never kept beyond its certificate, and neither is one that never got one.
            tidy.Add($"remove {identity.Key + MacSystem.Unfinished}, a key that an interrupted run left");
        }

        if (identity.Previous is { } kept && system.Stat(kept) is { Exists: true } keptAs && !keptAs.Is(PathKind.File, Layout.Root, Layout.Wheel, Identity.CertificateMode))
        {
            tidy.Add($"set ownership and mode of {kept}");
        }

        if (!key.Exists)
        {
            return new IdentityFacts(null, false, $"there is no key at {identity.Key}", tidy);
        }

        if (!certificate.Exists)
        {
            return new IdentityFacts(null, false, $"there is a key at {identity.Key} and no certificate for it", tidy);
        }

        // SECURITY INVARIANT: a key that anyone but root and its program's own group could have read is not
        // served with any longer. Who has read a file cannot be seen afterwards, so a key that is found
        // wider than it was written is taken to be known to others, and a new one is made.
        if (!key.Is(PathKind.File, Layout.Root, identity.Group, Identity.KeyMode))
        {
            return new IdentityFacts(null, false, $"{identity.Key} is {Owned(key)}, and a key is {Layout.Root}:{identity.Group} {Identity.KeyMode}: someone else may have read it", tidy);
        }

        byte[] certificateFile;
        byte[] keyFile;
        try
        {
            certificateFile = system.ReadFile(identity.Certificate);
            keyFile = system.ReadFile(identity.Key);
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException)
        {
            return new IdentityFacts($"{identity.Possessive} key and certificate could not be read: {unread.Message}", false, null, []);
        }

        try
        {
            using var read = Certificate(certificateFile);
            if (read is null)
            {
                return new IdentityFacts(null, false, $"{identity.Certificate} cannot be read as a certificate", tidy);
            }

            // SECURITY INVARIANT: a certificate of SwitchBoard's is within its scope or it is not used. A file
            // that was replaced by a wider one, an authority or another name, is not handed to a program to
            // serve with and is not left for an account to trust: it is made again.
            if (identity.Scope.Wider(read) is { Count: > 0 } wider)
            {
                return new IdentityFacts(null, false, $"its certificate is outside its scope. {string.Join(' ', wider)}", tidy);
            }

            if (!BelongsTo(read, keyFile))
            {
                return new IdentityFacts(null, false, $"the certificate at {identity.Certificate} does not belong to the key at {identity.Key}", tidy);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyFile);
        }

        if (!certificate.Is(PathKind.File, Layout.Root, Layout.Wheel, Identity.CertificateMode))
        {
            tidy.Add($"set ownership and mode of {identity.Certificate}");
        }

        return new IdentityFacts(null, false, null, tidy);
    }

    // SECURITY INVARIANT: an identity is made on this Mac, by root, and its key goes into one file and nowhere
    // else: not into a release, not into the record, not into what the installer says. The key is written
    // first. With the new key in place the old one is gone, in the same step, so that no key outlives its
    // certificate; and until the certificate follows, the two do not belong together, which the next run sees
    // and puts right by making both again.
    /// <summary>Makes a key and a certificate, in place of whatever was there.</summary>
    public static void Make(InstallContext context, Identity identity)
    {
        var system = context.System;

        // The certificate an account may have trusted is kept, one only and without its key, so that the
        // account can still find it to take that trust away.
        var keptPrevious = false;
        if (identity.Previous is { } previous && ReadCertificate(context, identity.Certificate) is { } replaced)
        {
            system.WriteFile(previous, replaced, Layout.Root, Layout.Wheel, Identity.CertificateMode);
            keptPrevious = true;
        }

        var made = TransportIdentity.Make(identity.Scope, context.Time.GetUtcNow());
        var key = Encoding.ASCII.GetBytes(made.KeyPem);
        try
        {
            system.WriteFile(identity.Key, key, Layout.Root, identity.Group, Identity.KeyMode);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        system.WriteFile(identity.Certificate, Encoding.ASCII.GetBytes(made.CertificatePem), Layout.Root, Layout.Wheel, Identity.CertificateMode);
        context.IdentitiesMade.Add(identity.Name);

        using var certificate = made.Certificate();
        var holdsUntil = Instant(new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero));
        if (!identity.IsTheDashboards)
        {
            context.Output.Line($"    Made {identity.Possessive} key and certificate. Its key is {ServerPin.Of(certificate)}; it holds until {holdsUntil}.");
            return;
        }

        context.Output.Line($"    Made {identity.Possessive} key and certificate, for {context.Layout.DashboardAddress} and for nothing else. Its key is {ServerPin.Of(certificate)}; it holds until {holdsUntil}.");
        context.Output.Line("    No account trusts it yet, and the installer changes no account's trust. Each account that opens the dashboard runs, as itself and without sudo:");
        context.Output.Line($"      {Layout.TrustWord}");
        if (keptPrevious)
        {
            context.Output.Line($"    The certificate it replaces is kept, without its key, at {identity.Previous}. An account that trusted that one takes the trust away with:");
            context.Output.Line($"      {Layout.UntrustWord} --certificate \"{identity.Previous}\"");
        }
    }

    /// <summary>
    /// When an identity's certificate stops holding, if that is within <see cref="CertificateScope.RenewedWithin"/>
    /// or already past. Null: it holds for longer, or there is none to ask.
    /// </summary>
    public static Lapse? Lapsing(InstallContext context, Identity identity)
    {
        if (ReadCertificate(context, identity.Certificate) is not { } file)
        {
            return null;
        }

        using var certificate = Certificate(file);
        if (certificate is null)
        {
            return null;
        }

        var runsOut = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        var left = runsOut - context.Time.GetUtcNow();
        return left <= CertificateScope.RenewedWithin
            ? new Lapse(runsOut, left < TimeSpan.Zero, Math.Max(0, (int)left.TotalDays))
            : null;
    }

    /// <summary>
    /// What an upgrade makes again, and only an upgrade: it is what restarts the daemon and the web gateway,
    /// and a new key is of no use to a program until it has started again.
    /// </summary>
    /// <remarks>
    /// The daemon's identity is made again with every release. Nothing but SwitchBoard's own programs binds
    /// to it, so nobody has to do anything about a new one, and a key never grows old. The dashboard's is
    /// made again only when its certificate is about to run out, because an account that trusted the old one
    /// has to trust the new one.
    /// </remarks>
    public static void RenewAtUpgrade(InstallContext context, bool toAnotherRelease)
    {
        var daemon = Identity.OfDaemon(context);
        if (!context.IdentitiesMade.Contains(daemon.Name))
        {
            if (toAnotherRelease)
            {
                context.Output.Line($"Making {daemon.Possessive} key and certificate again, as with every release.");
                Make(context, daemon);
            }
            else if (Lapsing(context, daemon) is { } lapse)
            {
                context.Output.Line($"Making {daemon.Possessive} key and certificate again: its certificate {lapse}.");
                Make(context, daemon);
            }
        }

        var dashboard = Identity.OfDashboard(context);
        if (!context.IdentitiesMade.Contains(dashboard.Name) && Lapsing(context, dashboard) is { } ending)
        {
            context.Output.Line($"Making {dashboard.Possessive} key and certificate again: its certificate {ending}.");
            Make(context, dashboard);
        }
    }

    /// <summary>The key an installed certificate carries, which is what the installer binds its checks to. Null when there is none to read.</summary>
    public static ServerPin? PinOf(InstallContext context, string certificatePath)
    {
        if (ReadCertificate(context, certificatePath) is not { } file)
        {
            return null;
        }

        using var certificate = Certificate(file);
        return certificate is null ? null : ServerPin.Of(certificate);
    }

    /// <summary>An instant as the installer writes it, in UTC.</summary>
    public static string Instant(DateTimeOffset instant) =>
        instant.ToUniversalTime().ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture);

    /// <summary>What a certificate's file holds, when it is a file that holds a certificate. Null otherwise.</summary>
    private static byte[]? ReadCertificate(InstallContext context, string path)
    {
        if (context.System.Stat(path).Kind != PathKind.File)
        {
            return null;
        }

        try
        {
            var file = context.System.ReadFile(path);
            using var certificate = Certificate(file);
            return certificate is null ? null : file;
        }
        catch (Exception unread) when (unread is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // Read with no key beside it: a certificate alone is public, and reading one keeps nothing anywhere.
    private static X509Certificate2? Certificate(byte[] file)
    {
        if (file.Length > Serving.LargestIdentityFileBytes)
        {
            return null;
        }

        try
        {
            return X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(file));
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    // Whether a certificate states the public key of a private key. The two are compared as keys and are
    // never joined: on a Mac, joining a certificate to its key has the system keep that key in a store of its
    // own, a file, and root has no reason to leave one anywhere.
    private static bool BelongsTo(X509Certificate2 certificate, byte[] keyFile)
    {
        if (keyFile.Length > Serving.LargestIdentityFileBytes)
        {
            return false;
        }

        var text = new char[Encoding.ASCII.GetCharCount(keyFile)];
        try
        {
            Encoding.ASCII.GetChars(keyFile, text);
            using var key = ECDsa.Create();
            key.ImportFromPem(text);
            return key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(certificate.PublicKey.ExportSubjectPublicKeyInfo());
        }
        catch (Exception unreadable) when (unreadable is CryptographicException or ArgumentException)
        {
            return false;
        }
        finally
        {
            Array.Clear(text);
        }
    }

    private static string Owned(PathInfo info) =>
        $"{info.Owner ?? "?"}:{info.Group ?? "?"} {info.Mode?.ToString(CultureInfo.InvariantCulture) ?? "?"}";
}

/// <summary>
/// Makes one of the two identities where there is none, and again where the one that is there is not as it
/// has to be: its key and its certificate do not belong together, the certificate is outside its scope, or
/// the key could have been read by someone it is not for.
/// </summary>
internal sealed class IdentityStep(Identity identity) : IStep
{
    public string Title =>
        $"{identity.Server} has a key and a certificate of its own, made on this Mac "
        + $"({identity.Certificate} {Layout.Root}:{Layout.Wheel} {Identity.CertificateMode}, {identity.Key} {Layout.Root}:{identity.Group} {Identity.KeyMode})";

    public StepState Check(InstallContext context)
    {
        var facts = Identities.Examine(context, identity);
        if (facts.Blocked is { } blocked)
        {
            return new StepState.Blocked(blocked);
        }

        // An account has to trust the dashboard's certificate for itself, so making one is said before it is done.
        var after = identity.IsTheDashboards
            ? $". Each account that opens the dashboard then trusts it for itself: {Layout.TrustWord}"
            : string.Empty;
        if (facts.Absent)
        {
            return new StepState.Needed($"make {identity.Possessive} key and certificate{after}");
        }

        if (facts.Remake is { } why)
        {
            return new StepState.Needed($"make {identity.Possessive} key and certificate again: {why}{after}");
        }

        return facts.Tidy.Count == 0 ? StepState.Ok : new StepState.Needed(string.Join("; ", facts.Tidy));
    }

    public void Apply(InstallContext context)
    {
        var facts = Identities.Examine(context, identity);
        if (facts.Blocked is { } blocked)
        {
            throw new InvalidOperationException(blocked);
        }

        if (facts.Absent || facts.Remake is not null)
        {
            Identities.Make(context, identity);
        }

        // What is left to put right needs no new key: a file that is the installer's own is given back its
        // owner and mode, and a key that an interrupted run left is removed.
        var system = context.System;
        if (system.Stat(identity.Key + MacSystem.Unfinished).Exists)
        {
            system.Delete(identity.Key + MacSystem.Unfinished);
        }

        string[] certificates = identity.Previous is { } previous ? [identity.Certificate, previous] : [identity.Certificate];
        foreach (var path in certificates)
        {
            if (system.Stat(path) is { Kind: PathKind.File } found && !found.Is(PathKind.File, Layout.Root, Layout.Wheel, Identity.CertificateMode))
            {
                system.WriteFile(path, system.ReadFile(path), Layout.Root, Layout.Wheel, Identity.CertificateMode);
            }
        }
    }
}
