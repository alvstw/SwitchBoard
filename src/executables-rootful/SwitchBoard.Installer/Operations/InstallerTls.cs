using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using SwitchBoard.Installer.Tls;
using static SwitchBoard.Installer.Layout.InstallerLayout;
using static SwitchBoard.Installer.Operations.ReleaseStaging;

namespace SwitchBoard.Installer.Operations;

internal sealed class InstallerTls(ISystem system, InstallerLayout layout, InstallerStateStore store, TimeProvider clock)
{
    private X509Certificate2 ReadCertificate(string path) =>
        X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(system.ReadFileBounded(path, 16384)));

    // SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED. Never copy arbitrary bytes from the private CA directory.
    private static byte[] CertificatePem(X509Certificate2 certificate) => Encoding.UTF8.GetBytes(certificate.ExportCertificatePem());

    private void LoadKey(ECDsa key, string path)
    {
        var bytes = system.ReadFileBounded(path, 4096);
        var chars = Encoding.UTF8.GetChars(bytes);
        try
        {
            key.ImportFromPem(chars);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            Array.Clear(chars);
        }
    }

    private void PlaceKey(string path, ECDsa key, int mode, string group)
    {
        var bytes = key.ExportPkcs8PrivateKey();
        var pem = PemEncoding.WriteUtf8("PRIVATE KEY"u8, bytes);
        try
        {
            system.PlaceFileAtomically(path, pem, mode, RootUser, group);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(pem);
        }
    }

    // A failed install can leave a fingerprint. Only upgrades and repairs inherit a recorded opt-in.
    internal static bool ShouldInstallTrust(bool sandbox, bool trustSystemCa, bool installing, CaTrustRecord? previous) =>
        !sandbox && (trustSystemCa || (!installing && previous is { InstalledToSystemTrust: true }));

    // Roll back system trust whenever an install, upgrade, or repair newly opted into system trust.
    internal static bool ShouldRollbackNewTrust(bool sandbox, bool trustSystemCa, CaTrustRecord? previous) =>
        !sandbox && trustSystemCa && previous is not { InstalledToSystemTrust: true };

    internal void Reconcile(bool trustSystemCa, bool installing)
    {
        var record = store.ReadCaTrustRecord();
        var installTrust = ShouldInstallTrust(system.IsSandbox, trustSystemCa, installing, record);
        byte[] caPem;
        if (record is null)
        {
            using var pair = ScopedRootCaGenerator.Generate(clock);
            Validate(pair.CaCertificate, pair.LeafCertificate, pair.CaKey, pair.LeafKey);
            PlaceKey(layout.CaKeyPath, pair.CaKey, Modes.PrivateFile, WheelGroup);
            caPem = CertificatePem(pair.CaCertificate);
            system.PlaceFileAtomically(layout.CaPemPath, caPem, Modes.PrivateFile, RootUser, WheelGroup);
            PlaceLeaf(pair);
            record = new(1, Hash(pair.CaCertificate.RawData), "ssl", DashboardHost, false, clock.GetUtcNow());
            store.WriteCaTrustRecord(record);
        }
        else
        {
            using var ca = ReadCertificate(layout.CaPemPath);
            if (record.CaSha256Hex != Hash(ca.RawData))
            {
                throw new InvalidDataException("The recorded CA was replaced.");
            }

            if (!system.HasPermissions(layout.CaKeyPath, Modes.PrivateFile, RootUser, WheelGroup))
            {
                throw new InvalidDataException("Unsafe CA private key permissions. The CA must be replaced.");
            }

            using var caKey = ECDsa.Create();
            LoadKey(caKey, layout.CaKeyPath);
            if (!ScopedRootCaGenerator.Matches(ca, caKey))
            {
                throw new InvalidDataException("The CA signing key does not match the recorded CA.");
            }

            caPem = CertificatePem(ca);
            if (!LeafUsable(ca, caKey))
            {
                using var pair = ScopedRootCaGenerator.IssueLeaf(ca, caKey, clock.GetUtcNow());
                Validate(ca, pair.LeafCertificate, caKey, pair.LeafKey);
                PlaceLeaf(pair);
            }
        }

        system.EnsureDirectory(layout.TlsPublicDir, Modes.PublicDir, RootUser, WheelGroup);
        system.PlaceFileAtomically(layout.PublicCaPemPath, caPem, Modes.PublicFile, RootUser, WheelGroup);
        Observe();
        if (installTrust)
        {
            // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
            // Record intent before mutating System Keychain so rollback always cleans up even on partial failure.
            store.WriteCaTrustRecord(record with { InstalledToSystemTrust = true, InstalledAtUtc = clock.GetUtcNow() });
            system.InstallScopedSystemTrust(layout.CaPemPath, record.CaSha256Hex, DashboardHost);
        }
    }

    private bool LeafUsable(X509Certificate2 ca, ECDsa caKey)
    {
        if (!system.Exists(layout.LeafPemPath) || !system.Exists(layout.LeafKeyPath) ||
            !system.HasPermissions(layout.LeafKeyPath, Modes.GroupFile, RootUser, ServiceUser) ||
            !system.HasPermissions(layout.LeafPemPath, Modes.GroupFile, RootUser, ServiceUser))
        {
            return false;
        }

        try
        {
            using var leaf = ReadCertificate(layout.LeafPemPath);
            using var key = ECDsa.Create();
            LoadKey(key, layout.LeafKeyPath);
            Validate(ca, leaf, caKey, key);
            return leaf.NotAfter.ToUniversalTime() > clock.GetUtcNow().UtcDateTime.AddDays(14);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or InvalidDataException or InstallerFailure)
        {
            return false;
        }
    }

    private void PlaceLeaf(ScopedCertificates pair)
    {
        PlaceKey(layout.LeafKeyPath, pair.LeafKey, Modes.GroupFile, ServiceUser);
        system.PlaceFileAtomically(layout.LeafPemPath, CertificatePem(pair.LeafCertificate), Modes.GroupFile, RootUser, ServiceUser);
    }

    private void Validate(X509Certificate2 ca, X509Certificate2 leaf, ECDsa caKey, ECDsa leafKey)
    {
        InstallerStateStore.Require(ScopedRootCaGenerator.ValidateCertificateScope(ca, leaf, clock.GetUtcNow()));
        if (!ScopedRootCaGenerator.Matches(ca, caKey) || !ScopedRootCaGenerator.Matches(leaf, leafKey))
        {
            throw new InvalidDataException("A TLS private key does not match its certificate.");
        }
    }

    internal string Observe()
    {
        if (!system.HasPermissions(layout.CaKeyPath, Modes.PrivateFile, RootUser, WheelGroup) ||
            !system.HasPermissions(layout.LeafKeyPath, Modes.GroupFile, RootUser, ServiceUser))
        {
            throw new InvalidDataException("Unsafe TLS key permissions.");
        }

        using var ca = ReadCertificate(layout.CaPemPath);
        using var leaf = ReadCertificate(layout.LeafPemPath);
        using var caKey = ECDsa.Create();
        using var leafKey = ECDsa.Create();
        LoadKey(caKey, layout.CaKeyPath);
        LoadKey(leafKey, layout.LeafKeyPath);
        Validate(ca, leaf, caKey, leafKey);
        var record = store.ReadCaTrustRecord();
        if (record is null || record.CaSha256Hex != Hash(ca.RawData))
        {
            throw new InvalidDataException("CA trust fingerprint mismatch.");
        }

        if (!system.Exists(layout.PublicCaPemPath) ||
            !system.HasPermissions(layout.PublicCaPemPath, Modes.PublicFile, RootUser, WheelGroup))
        {
            throw new InvalidDataException("Missing public CA or unsafe permissions.");
        }

        // Exact PEM equality also rejects appended private keys, additional certificates and trailing data.
        var publicPem = system.ReadFileBounded(layout.PublicCaPemPath, 16384);
        if (!publicPem.AsSpan().SequenceEqual(CertificatePem(ca)))
        {
            throw new InvalidDataException("The public CA does not match the recorded certificate.");
        }

        return Hash(leaf.PublicKey.ExportSubjectPublicKeyInfo());
    }

    internal void Remove(bool forceRemoveRecordedCa = false)
    {
        var record = store.ReadCaTrustRecord();
        if (record is null && system.Exists(layout.CaPemPath))
        {
            throw new InvalidDataException("Missing CA trust record. Preserve the CA for recovery.");
        }

        if (record is not null && (record.InstalledToSystemTrust || forceRemoveRecordedCa))
        {
            using var ca = ReadCertificate(layout.CaPemPath);
            if (Hash(ca.RawData) != record.CaSha256Hex)
            {
                throw new InvalidDataException("Refusing to remove an unrecorded CA.");
            }

            system.RemoveScopedSystemTrust(record.CaSha256Hex);
            store.WriteCaTrustRecord(record with { InstalledToSystemTrust = false });
        }
    }
}
