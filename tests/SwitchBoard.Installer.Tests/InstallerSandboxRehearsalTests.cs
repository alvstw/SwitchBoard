using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Fsm;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

// Program writes to the process console. Keep its short capture window isolated from other test classes.
[CollectionDefinition("Installer console", DisableParallelization = true)]
public sealed class InstallerConsoleCollection { }

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT
[Collection("Installer console")]
public sealed class InstallerSandboxRehearsalTests
{
    private static readonly FixedTimeProvider Clock = new();

    [Fact]
    public void PlanNeverCreatesTheSandboxOrAcquiresAWriteLock() => Rehearse(s =>
    {
        foreach (var operation in Enum.GetValues<InstallOperation>())
        {
            var plan = s.Installer.Plan(operation, new()).Value;
            Assert.Contains("Sandbox rehearsal", plan);
            Assert.Contains(InstallReconcileFsm.PlannedStepsFor(operation)[0].ToString(), plan);
        }

        foreach (var command in new[] { "install", "upgrade", "repair" })
        {
            Assert.Contains("Skip System Keychain trust (headless default; desktop users run 'switchboard trust-ca').",
                s.Cli(0, "plan", command));
            Assert.Contains("Scope System TLS trust to ssl switchboard.localhost (--trust-system-ca).",
                s.Cli(0, "plan", command, "--trust-system-ca"));
        }

        Assert.Empty(s.Files.Operations);
        Assert.False(Directory.Exists(s.Layout.RootPrefix));
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InstallStagesPinnedBinariesScopedTlsAndJobsWithoutChangingTrust(bool trustSystemCa) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0", TrustSystemCa: trustSystemCa)));
        var layout = s.Layout;
        var state = s.State;
        Assert.Equal(1, state.SchemaVersion);
        Assert.Equal(Clock.GetUtcNow(), state.InstalledAtUtc);
        Assert.Null(state.Previous);
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        var artifact = state.Current.Artifact;
        var dir = s.Release("1.0.0");
        Assert.Equal(artifact.RootBinarySha256Hex, Hash(dir + "/bin/switchboard-root"));
        Assert.Equal(artifact.DaemonBinarySha256Hex, Hash(dir + "/bin/switchboard-daemon"));
        Assert.Equal(artifact.InstallerBinarySha256Hex, Hash(dir + "/bin/switchboard-installer"));
        Assert.Equal(artifact.CliBinarySha256Hex, Hash(dir + "/bin/switchboard"));
        Assert.Equal(artifact.EngineBinarySha256Hex, Hash(dir + "/engine/mihomo"));
        Assert.Equal(artifact.EngineBinarySizeBytes, new FileInfo(dir + "/engine/mihomo").Length);
        Assert.Equal(UpdatePolicy.CreateDefault(Clock.GetUtcNow()), s.Store.ReadUpdatePolicy());
        Assert.Equal(LaunchdJobRenderer.RenderRootDaemonPlist(layout), File.ReadAllText(layout.RootPlistPath));
        Assert.Equal(LaunchdJobRenderer.RenderDaemonPlist(layout), File.ReadAllText(layout.DaemonPlistPath));
        Assert.False(File.Exists(layout.UpdaterPlistPath));
        Assert.Contains("LoadServiceJob " + layout.RootPlistPath, s.Files.Operations);
        Assert.Contains("LoadServiceJob " + layout.DaemonPlistPath, s.Files.Operations);
        var trust = s.Trust;
        Assert.Equal("ssl", trust.Policy);
        Assert.Equal("switchboard.localhost", trust.PolicyString);
        Assert.False(trust.InstalledToSystemTrust);
        Assert.DoesNotContain(s.Files.Operations, entry => entry.StartsWith("InstallScopedSystemTrust", StringComparison.Ordinal));
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(layout.CaPemPath));
        using var leaf = X509Certificate2.CreateFromPem(File.ReadAllText(layout.LeafPemPath));
        Assert.Equal(Convert.ToHexStringLower(ca.GetCertHash(HashAlgorithmName.SHA256)), trust.CaSha256Hex);
        Assert.True(ScopedRootCaGenerator.ValidateCertificateScope(ca, leaf, Clock.GetUtcNow()).IsSuccess);
        var leafPin = Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo()));
        Assert.Contains("CheckDaemonTlsKey switchboard.localhost:7780 " + leafPin, s.Files.Operations);
        Assert.Contains("PlaceFileAtomically 600 root:wheel " + layout.CaKeyPath, s.Files.Operations);
        Assert.Contains("PlaceFileAtomically 640 root:_switchboard " + layout.LeafKeyPath, s.Files.Operations);
    });

    [Fact]
    public void PublicCaIsOnlyTheRecordedCertificateAndPrivateFilesStayPrivate() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        Assert.Equal(layout.BaseDir + "/tls/public/ca.pem", layout.PublicCaPemPath);
        Assert.Contains("EnsureDirectory 755 root:wheel " + layout.TlsPublicDir, s.Files.Operations);
        Assert.Contains("PlaceFileAtomically 644 root:wheel " + layout.PublicCaPemPath, s.Files.Operations);
        Assert.Equal((UnixFileMode)Modes.PublicDir, File.GetUnixFileMode(layout.TlsPublicDir));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(layout.PublicCaPemPath));
        Assert.Equal((UnixFileMode)Modes.PrivateDir, File.GetUnixFileMode(layout.TlsCaDir));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.CaKeyPath));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.CaPemPath));
        Assert.Equal(Hash(layout.CaPemPath), Hash(layout.PublicCaPemPath));
        var pem = File.ReadAllText(layout.PublicCaPemPath);
        Assert.DoesNotContain("PRIVATE KEY", pem);
        using var certificate = X509Certificate2.CreateFromPem(pem);
        Assert.Equal(s.Trust.CaSha256Hex, Convert.ToHexStringLower(certificate.GetCertHash(HashAlgorithmName.SHA256)));
    });

    [Theory]
    [InlineData("missing")]
    [InlineData("permissions")]
    [InlineData("different-certificate")]
    [InlineData("appended-key")]
    [InlineData("extra-bytes")]
    public void ObserveRejectsPublicCaDriftAndRepairRestoresOnlyTheCertificate(string drift) => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        var path = layout.PublicCaPemPath;
        var original = File.ReadAllBytes(layout.CaPemPath);
        var tls = new InstallerTls(s.Files, layout, s.Store, Clock);
        var leaf = tls.Observe();
        switch (drift)
        {
            case "missing":
                File.Delete(path);
                Directory.Delete(layout.TlsPublicDir);
                break;
            case "permissions":
                File.SetUnixFileMode(path, (UnixFileMode)Modes.PrivateFile);
                break;
            case "different-certificate":
                File.WriteAllBytes(path, File.ReadAllBytes(layout.LeafPemPath));
                break;
            case "appended-key":
                const string marker = "\n-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----";
                File.AppendAllText(path, marker);
                File.AppendAllText(layout.CaPemPath, marker);
                break;
            case "extra-bytes":
                File.AppendAllText(path, "\n");
                break;
            default:
                throw new ArgumentException(nameof(drift));
        }

        Assert.Throws<InvalidDataException>(() => tls.Observe());
        Success(s.Installer.Repair(new()));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(path));
        Assert.Equal(leaf, tls.Observe());
    });

    [Fact]
    public void UpgradePublishesTheExistingCaForAnInstallationWithoutAPublicCopy() => Rehearse(s =>
    {
        s.Install();
        var original = s.Trust;
        File.Delete(s.Layout.PublicCaPemPath);
        Directory.Delete(s.Layout.TlsPublicDir);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        Assert.Equal(original, s.Trust);
        Assert.Equal(Hash(s.Layout.CaPemPath), Hash(s.Layout.PublicCaPemPath));
    });

    [Fact]
    public void SignedUpgradeAcceptsNewerEngineVersionFromSignedManifestAndRollsBackCleanly()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var altArchiveSha = new string('9', 64);

        // Fresh install must still reject an engine release that differs from MihomoReleaseCatalog.
        Rehearse(fresh =>
        {
            var installer = fresh.WithTrust(key);
            var mismatched = fresh.SignedSource(
                key, "1.0.0", sequence: 1, machO: true,
                sourceDir: fresh.Layout.RootPrefix + "/src-bad-fresh",
                engineVersion: "v1.19.37",
                engineArchiveSha256: altArchiveSha);
            var err = Assert.IsType<SecurityViolationError>(installer.Install(mismatched).Error);
            Assert.Contains("Engine release differs from the pinned catalog.", err.Message, StringComparison.Ordinal);
        });

        Rehearse(s =>
        {
            var installer = s.WithTrust(key);
            var v100 = s.SignedSource(
                key, "1.0.0", sequence: 1, machO: true,
                sourceDir: s.Layout.RootPrefix + "/src-1.0.0");
            Success(installer.Install(v100));
            Assert.Equal(MihomoReleaseCatalog.PinnedVersion, s.State.Current.Artifact.EngineVersion);

            var v110 = s.SignedSource(
                key, "1.1.0", sequence: 2, machO: true,
                sourceDir: s.Layout.RootPrefix + "/src-1.1.0",
                engineVersion: "v1.19.37",
                engineArchiveSha256: altArchiveSha);
            var expectedV110EngineHash = Hash(v110.SourcePath! + "/engine/mihomo");
            Success(installer.Upgrade(v110));
            Assert.Equal("1.1.0", s.State.Current.Version);
            Assert.Equal("v1.19.37", s.State.Current.Artifact.EngineVersion);
            Assert.Equal(altArchiveSha, s.State.Current.Artifact.EngineArchiveSha256Hex);
            Assert.Equal("v1.19.37", s.State.Current.Engine.VersionLabel);
            Assert.Equal(expectedV110EngineHash, s.State.Current.Engine.PinnedSha256Hex);
            Assert.Equal(expectedV110EngineHash, Hash(s.Release("1.1.0") + "/engine/mihomo"));

            Success(installer.Rollback(new()));
            Assert.Equal("1.0.0", s.State.Current.Version);
            Assert.Equal(MihomoReleaseCatalog.PinnedVersion, s.State.Current.Artifact.EngineVersion);
            Assert.Equal("1.1.0", s.State.Previous!.Version);

            // Re-applying the retained 1.1.0 slot after rollback must also accept the signed v1.19.37 engine.
            Success(installer.Upgrade(v110));
            Assert.Equal("1.1.0", s.State.Current.Version);
            Assert.Equal("v1.19.37", s.State.Current.Artifact.EngineVersion);
            Assert.Equal(expectedV110EngineHash, Hash(s.Release("1.1.0") + "/engine/mihomo"));

            // Tampering with engine/mihomo bytes in a signed cross-version upgrade must still fail closed.
            var tampered = s.SignedSource(
                key, "1.2.0", sequence: 3, machO: true,
                sourceDir: s.Layout.RootPrefix + "/src-1.2.0",
                engineVersion: "v1.19.38",
                engineArchiveSha256: new string('8', 64));
            var tamperedEnginePath = tampered.SourcePath! + "/engine/mihomo";
            var bytes = File.ReadAllBytes(tamperedEnginePath);
            bytes[^1] ^= 0xFF;
            File.WriteAllBytes(tamperedEnginePath, bytes);
            var tamperErr = Assert.IsType<SecurityViolationError>(installer.Upgrade(tampered).Error);
            Assert.Contains("Executable digest mismatch.", tamperErr.Message, StringComparison.Ordinal);
            Assert.Equal("1.1.0", s.State.Current.Version);

            // A signed cross-version upgrade whose binary digest matches but declared size differs must fail closed.
            var wrongSize = s.SignedSource(
                key, "1.2.0", sequence: 3, machO: true,
                sourceDir: s.Layout.RootPrefix + "/src-1.2.0-size",
                engineVersion: "v1.19.38",
                engineArchiveSha256: new string('8', 64),
                engineBinarySizeBytesOverride: new FileInfo(tamperedEnginePath).Length + 1);
            var sizeErr = Assert.IsType<SecurityViolationError>(installer.Upgrade(wrongSize).Error);
            Assert.Contains("Bundled engine size or runtime mismatch.", sizeErr.Message, StringComparison.Ordinal);
            Assert.Equal("1.1.0", s.State.Current.Version);
        });
    }

    // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
    [Fact]
    public void OnlyUpdateMetadataIsDaemonReadableAcrossReleaseAndPolicyChanges() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        Assert.Contains("EnsureDirectory 750 root:_switchboard " + layout.StateDir, s.Files.Operations);
        Assert.Contains("PlaceFileAtomically 600 root:wheel " + layout.CaTrustRecordPath, s.Files.Operations);
        AssertStatePermissions();

        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Stable, UpdateMode.NotifyOnly));
        AssertStatePermissions();
        File.SetUnixFileMode(layout.StateDir, (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        AssertStatePermissions();
        Success(s.Installer.Rollback(new()));
        AssertStatePermissions();

        void AssertStatePermissions()
        {
            // Sandbox ownership is simulated. Check each requested identity and the actual modes on disk.
            Assert.Equal((UnixFileMode)Modes.GroupDir, File.GetUnixFileMode(layout.StateDir));
            foreach (var path in new[] { layout.UpdatePolicyPath, layout.ReleaseStatePath })
            {
                Assert.Equal((UnixFileMode)Modes.GroupFile, File.GetUnixFileMode(path));
                Assert.Contains("PlaceFileAtomically 640 root:_switchboard " + path, s.Files.Operations);
            }

            Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.CaTrustRecordPath));
            Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.EngineBinaryStatePath));
            Assert.Contains("PlaceFileAtomically 600 root:wheel " + layout.EngineBinaryStatePath, s.Files.Operations);
            Assert.All(s.Files.Operations.Where(op => op.Contains(layout.StateDir + "/", StringComparison.Ordinal) &&
                op.StartsWith("PlaceFileAtomically ", StringComparison.Ordinal)), op =>
                Assert.StartsWith(op.EndsWith(layout.UpdatePolicyPath, StringComparison.Ordinal) ||
                    op.EndsWith(layout.ReleaseStatePath, StringComparison.Ordinal)
                    ? "PlaceFileAtomically 640 root:_switchboard " : "PlaceFileAtomically 600 root:wheel ", op));
        }
    });

    [Fact]
    public void RepairRestrictsPrivateRecordsBeforeRestoringDaemonReadAccess() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        var revision = layout.StateDir + "/revision-state.json";
        File.WriteAllText(revision, "revision");
        File.WriteAllText(layout.EngineRunStatePath, "run-state");
        File.WriteAllText(layout.SystemProxyJournalPath, "journal");
        var privateFiles = new[]
        {
            layout.CaTrustRecordPath,
            layout.EngineBinaryStatePath,
            layout.EngineRunStatePath,
            layout.LaunchdDigestsPath,
            revision,
            layout.SystemProxyJournalPath,
        };
        var original = privateFiles.ToDictionary(path => path, File.ReadAllBytes);
        File.SetUnixFileMode(layout.StateDir, (UnixFileMode)Modes.PrivateDir);
        File.SetUnixFileMode(layout.UpdatePolicyPath, (UnixFileMode)Modes.PrivateFile);
        File.SetUnixFileMode(layout.ReleaseStatePath, (UnixFileMode)Modes.PublicFile);
        foreach (var path in privateFiles)
        {
            File.SetUnixFileMode(path, (UnixFileMode)Modes.GroupFile);
        }

        File.SetUnixFileMode(layout.EngineRunStatePath, (UnixFileMode)Modes.PublicFile);

        var count = s.Files.Operations.Count;
        Success(s.Installer.Repair(new()));
        var operations = s.Files.Operations.Skip(count).ToList();
        var grant = operations.IndexOf("EnsureDirectory 750 root:_switchboard " + layout.StateDir);
        Assert.True(grant >= 0);
        Assert.Equal((UnixFileMode)Modes.GroupDir, File.GetUnixFileMode(layout.StateDir));
        foreach (var path in new[] { layout.UpdatePolicyPath, layout.ReleaseStatePath })
        {
            Assert.Contains("PlaceFileAtomically 640 root:_switchboard " + path, operations);
            Assert.Equal((UnixFileMode)Modes.GroupFile, File.GetUnixFileMode(path));
        }

        foreach (var path in privateFiles)
        {
            Assert.Contains("EnsurePrivateFile 600 root:wheel " + path, operations.Take(grant));
            Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(path));
            Assert.Equal(original[path], File.ReadAllBytes(path));
        }
    });

    [Fact]
    public void RepairRefusesALinkedPrivateRecordBeforeGrantingDirectoryAccess() => Rehearse(s =>
    {
        s.Install();
        File.SetUnixFileMode(s.Layout.StateDir, (UnixFileMode)Modes.PrivateDir);
        var target = s.Layout.RootPrefix + "/unrelated";
        File.WriteAllText(target, "unchanged");
        File.SetUnixFileMode(target, (UnixFileMode)Modes.PublicFile);
        File.CreateSymbolicLink(s.Layout.SystemProxyJournalPath, target);
        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Equal((UnixFileMode)Modes.PrivateDir, File.GetUnixFileMode(s.Layout.StateDir));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(target));
    });

    [Fact]
    public void UpgradeBacksUpBothJobsRejectsDowngradeAndRollbackRestoresTheSavedBytes() => Rehearse(s =>
    {
        s.Install();
        var jobs = s.MarkOriginalJobs();
        var original = s.State.Current;
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(original, s.State.Previous);
        Assert.NotEqual(original.Engine.PinnedSha256Hex, s.State.Current.Engine.PinnedSha256Hex);
        foreach (var (path, bytes) in jobs)
        {
            Assert.Equal(bytes, File.ReadAllBytes(s.SavedJob("1.0.0", path)));
            Assert.NotEqual(bytes, File.ReadAllBytes(path));
        }

        var upgraded = s.State;
        Assert.IsType<BusinessRuleError>(s.Installer.Upgrade(new(Version: "1.0.0")).Error);
        Assert.IsType<BusinessRuleError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Equal(upgraded, s.State);
        Success(s.Installer.Rollback(new()));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.Equal(original, s.State.Current);
        Assert.Equal(upgraded.Current, s.State.Previous);
        foreach (var (path, bytes) in jobs)
        {
            Assert.Equal(bytes, File.ReadAllBytes(path));
        }
    });

    [Fact]
    public void FailedDaemonVerificationRestoresTheOldSelectionJobsAndHealthyServiceBeforeCleanup() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        Success(installer.Install(s.SignedSource(key, "1.0.0", 7)));
        var jobs = s.MarkOriginalJobs();
        var original = s.State;
        Assert.Equal(7L, original.LastManifestSequence);
        s.Files.FailNextTlsCheck = true;
        var result = installer.Upgrade(s.SignedSource(key, "1.1.0", 8));
        Assert.IsType<TimeoutError>(result.Error);
        Assert.Equal(new[] { s.Release("1.0.0"), s.Release("1.1.0"), s.Release("1.0.0") }, s.Files.CheckedReleases);
        Assert.Equal(original, s.State);
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        foreach (var (path, bytes) in jobs)
        {
            Assert.Equal(bytes, File.ReadAllBytes(path));
        }
    });

    [Theory]
    [InlineData("local.switchboard.daemon.plist")]
    [InlineData("local.switchboard.engine.plist")]
    public void FreshInstallRefusesLeftoverLegacyLaunchDaemons(string legacyPlist) => Rehearse(s =>
    {
        var legacyDir = s.Layout.RootPrefix + "/Library/LaunchDaemons";
        Directory.CreateDirectory(legacyDir);
        File.WriteAllText(Path.Combine(legacyDir, legacyPlist), "<plist/>");
        var result = s.Installer.Install(new(Version: "1.0.0"));
        var error = Assert.IsType<UnavailableError>(result.Error);
        Assert.Contains("legacy", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(s.Store.ReadReleaseState());
    });

    [Fact]
    public void InstallTlsPersistsTrustIntentBeforeMutationAndRollbackCallsRemoveScopedSystemTrustOnFailure() => Rehearse(s =>
    {
        s.Install();
        Assert.False(s.Trust.InstalledToSystemTrust);

        var failingSystem = new FailingTrustRehearsalSystem(s.Layout.RootPrefix);
        var store = new InstallerStateStore(failingSystem, s.Layout);
        var tls = new InstallerTls(failingSystem, s.Layout, store, Clock);

        Assert.Throws<IOException>(() => tls.Reconcile(trustSystemCa: true, installing: false));
        // InstalledToSystemTrust must already be persisted before InstallScopedSystemTrust threw.
        Assert.True(store.ReadCaTrustRecord()!.InstalledToSystemTrust);

        tls.Remove(forceRemoveRecordedCa: true);
        Assert.False(store.ReadCaTrustRecord()!.InstalledToSystemTrust);
        Assert.Contains(failingSystem.Operations, op => op.StartsWith("RemoveScopedSystemTrust", StringComparison.Ordinal));
    });

    [Fact]
    public void FailedUpgradeTlsOptInCanBeRolledBackWithoutDeletingCaFiles() => Rehearse(s =>
    {
        s.Install();
        Assert.False(s.Trust.InstalledToSystemTrust);

        var liveSystem = new LiveTrustRehearsalSystem(s.Layout.RootPrefix);
        var store = new InstallerStateStore(liveSystem, s.Layout);
        var tls = new InstallerTls(liveSystem, s.Layout, store, Clock);
        Assert.True(InstallerTls.ShouldRollbackNewTrust(sandbox: false, trustSystemCa: true, store.ReadCaTrustRecord()));

        tls.Reconcile(trustSystemCa: true, installing: false);
        Assert.True(s.Trust.InstalledToSystemTrust);
        Assert.Contains(liveSystem.Operations, op => op.StartsWith("InstallScopedSystemTrust", StringComparison.Ordinal));

        tls.Remove();
        Assert.False(s.Trust.InstalledToSystemTrust);
        Assert.Contains(liveSystem.Operations, op => op.StartsWith("RemoveScopedSystemTrust", StringComparison.Ordinal));
        Assert.True(File.Exists(s.Layout.CaPemPath));
        Assert.True(File.Exists(s.Layout.LeafPemPath));
    });

    [Fact]
    public void RollbackRemovesSystemTrustEvenWhenJobRollbackThrows() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var source = s.SignedSource(key, "1.0.0", 7, machO: true);
        var trustRing = PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value;
        var liveSystem = new FailingRollbackRehearsalSystem(s.Layout.RootPrefix)
        {
            FailNextTlsCheck = true,
            FailStopJobDuringRollback = true,
        };
        var installer = new InstallerOrchestrator(liveSystem, Clock, trustRing);
        var store = new InstallerStateStore(liveSystem, s.Layout);

        var result = installer.Install(source with { TrustSystemCa = true });
        Assert.IsType<UnavailableError>(result.Error);
        // Even though job rollback threw during cutover restoration, RemoveScopedSystemTrust must still run,
        // while staged binaries must be preserved because `current` still points at them.
        Assert.Contains(liveSystem.Operations, op => op.StartsWith("InstallScopedSystemTrust", StringComparison.Ordinal));
        Assert.Contains(liveSystem.Operations, op => op.StartsWith("RemoveScopedSystemTrust", StringComparison.Ordinal));
        Assert.False(store.ReadCaTrustRecord()!.InstalledToSystemTrust);
        Assert.Equal(s.Release("1.0.0"), liveSystem.ReadLink(s.Layout.CurrentLinkPath));
        Assert.True(Directory.Exists(s.Release("1.0.0")));
    });

    [Fact]
    public void SignedZipArchiveInstallsAndUpgradesDirectlyWithoutUnpackingAndRejectsUnsafeZipEntries() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v1Zip = s.SignedZip(key, "1.0.0", 7, wrappedInRootFolder: true, includeDashboard: true, includeDocs: true);
        var v2Zip = s.SignedZip(key, "1.1.0", 8, wrappedInRootFolder: false, includeDashboard: true, includeDocs: false);

        Success(installer.Install(new(SourcePath: v1Zip)));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.Equal(7L, s.State.LastManifestSequence);
        Assert.True(File.Exists(s.Release("1.0.0") + "/dashboard/index.html"));
        Assert.False(File.Exists(s.Release("1.0.0") + "/README.md"));

        Success(installer.Upgrade(new(SourcePath: v2Zip)));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(8L, s.State.LastManifestSequence);

        // Unsafe zip entries (zip-slip, symlink, unexpected file, case-insensitive duplicate) must all fail closed.
        foreach (var poison in new[] { "traversal", "symlink", "unexpected", "duplicate" })
        {
            var badZip = s.PoisonedZip(v2Zip, poison);
            Assert.IsType<SecurityViolationError>(installer.Upgrade(new(SourcePath: badZip)).Error);
            s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        }
    });

    [Theory]
    [InlineData(null)]
    [InlineData(6L)]
    public void UpgradeRejectsAMissingOrLowerSignedSequence(long? sequence) => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Success(s.WithTrust(key).Install(s.SignedSource(key, "1.0.0", 7)));
        var before = s.State;
        Assert.Equal(7L, before.LastManifestSequence);
        var result = s.WithTrust(key).Upgrade(s.SignedSource(key, "1.1.0", sequence));
        Assert.IsType<SecurityViolationError>(result.Error);
        Assert.Equal(before, s.State);
        Assert.False(Directory.Exists(s.Release("1.1.0")));
    });

    [Fact]
    public void RollbackAndRepairPreserveTheHighestCommittedSequence() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        Success(installer.Install(s.SignedSource(key, "1.0.0", 7)));
        Success(installer.Upgrade(s.SignedSource(key, "1.1.0", 9)));
        Assert.Equal(9L, s.State.LastManifestSequence);
        Success(s.Installer.Rollback(new()));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.Equal(9L, s.State.LastManifestSequence);
        Success(s.Installer.Repair(new()));
        Assert.Equal(9L, s.State.LastManifestSequence);

        Assert.IsType<SecurityViolationError>(installer.Upgrade(s.SignedSource(key, "1.1.0", 8)).Error);
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Success(installer.Upgrade(s.SignedSource(key, "1.1.0", 9)));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(9L, s.State.LastManifestSequence);
    });

    [Fact]
    public void ReleaseStateAcceptsAnAbsentSequenceAndRejectsANonpositiveOne() => Rehearse(s =>
    {
        s.Install();
        var state = s.State;
        Assert.Null(state.LastManifestSequence);
        var path = s.Layout.ReleaseStatePath;
        var original = File.ReadAllText(path);
        File.WriteAllText(path, original.Replace(",\"lastManifestSequence\":null", "", StringComparison.Ordinal));
        Assert.DoesNotContain("lastManifestSequence", File.ReadAllText(path));
        Assert.Equal(state, s.State);
        foreach (var invalid in new[] { 0L, -1L })
        {
            s.Store.WriteReleaseState(state with { LastManifestSequence = invalid });
            Assert.Throws<InvalidDataException>(() => s.Store.ReadReleaseState());
        }
    });

    [Fact]
    public void OverrideSurvivesManualUpgradeUntilExplicitResetAndOnlyTwoReleasesRemain() => Rehearse(s =>
    {
        s.Install();
        var (path, pin) = s.OverrideFile();
        Success(s.Installer.EngineSetBinary(path, pin));
        var before = s.State.Current.Engine;
        var plan = s.Installer.Plan(InstallOperation.Upgrade, new()).Value;
        Assert.Contains("Warning: preserve AdminOverride", plan);
        Assert.Contains(pin, plan);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.AdminOverride);
        Assert.Equal(before, s.State.Current.Engine);
        Assert.Equal(pin, Hash(s.Release("1.1.0") + "/engine/override-" + pin));
        Assert.Contains("--reset-engine-binary", s.Cli(0, "plan", "upgrade", "--reset-engine-binary"));
        Success(s.Installer.Upgrade(new(Version: "1.2.0", ResetEngineBinary: true)));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.False(File.Exists(s.Release("1.2.0") + "/engine/override-" + pin));
    });

    [Fact]
    public void AutoApplyRefusesAnOverridePinnedAgainstAnOlderBundleBeforeStaging() => Rehearse(s =>
    {
        s.Install();
        var (path, pin) = s.OverrideFile();
        Success(s.Installer.EngineSetBinary(path, pin));
        var options = new InstallerOptions(Version: "1.1.0", NonInteractive: true);
        Assert.IsType<ForbiddenError>(s.Installer.Upgrade(options).Error);
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Stable, UpdateMode.AutoApply));
        Assert.IsType<ForbiddenError>(s.Installer.Upgrade(options with { ResetEngineBinary = true }).Error);

        // Sandbox releases share one catalog. Model an override retained from an older engine in both records.
        var state = s.State;
        var engine = state.Current.Engine with { BundledVersionAtSet = "older-bundle" };
        s.Store.WriteEngineBinaryState(engine.Validate());
        s.Store.WriteReleaseState(state with { Current = state.Current with { Engine = engine } });
        var count = s.Files.Operations.Count;
        Assert.IsType<BusinessRuleError>(s.Installer.Upgrade(options).Error);
        Assert.Empty(s.Files.Operations.Skip(count));
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);
    });

    [Fact]
    public void IncompatibleConfigurationBlocksUnattendedCutoverAndRemovesStaging() => Rehearse(s =>
    {
        s.Install();
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Stable, UpdateMode.AutoApply));
        var state = s.State;
        s.Files.RejectConfiguration = true;
        var count = s.Files.Operations.Count;
        Assert.IsType<BusinessRuleError>(s.Installer.Upgrade(new(Version: "1.1.0", NonInteractive: true)).Error);
        var operations = s.Files.Operations.Skip(count).ToArray();
        Assert.Contains(operations, op => op.StartsWith("VerifyEngineConfigOffline ", StringComparison.Ordinal));
        Assert.DoesNotContain(operations, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(state, s.State);
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void RepairRecreatesMissingDirectoriesLeafAndJobsWhilePreservingStateAndData() => Rehearse(s =>
    {
        s.Install();
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Beta, UpdateMode.NotifyOnly));
        Success(s.Installer.Upgrade(new(Version: "1.1.0-beta.1")));
        var layout = s.Layout;
        var state = s.State;
        var policy = s.Store.ReadUpdatePolicy();
        var trust = s.Trust;
        var data = layout.DataDir + "/preserved";
        File.WriteAllText(data, "unchanged");
        Directory.Delete(layout.RunRootLocalDir);
        File.Delete(layout.LeafPemPath);
        File.Delete(layout.LeafKeyPath);
        File.Delete(layout.RootPlistPath);
        File.WriteAllText(layout.DaemonPlistPath, "drift");
        Success(s.Installer.Repair(new()));
        Assert.True(Directory.Exists(layout.RunRootLocalDir));
        Assert.True(File.Exists(layout.LeafKeyPath));
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(layout.CaPemPath));
        using var leaf = X509Certificate2.CreateFromPem(File.ReadAllText(layout.LeafPemPath));
        Assert.True(ScopedRootCaGenerator.ValidateCertificateScope(ca, leaf, Clock.GetUtcNow()).IsSuccess);
        Assert.Equal(LaunchdJobRenderer.RenderRootDaemonPlist(layout), File.ReadAllText(layout.RootPlistPath));
        Assert.Equal(LaunchdJobRenderer.RenderDaemonPlist(layout), File.ReadAllText(layout.DaemonPlistPath));
        Assert.Equal(state, s.State);
        Assert.Equal(policy, s.Store.ReadUpdatePolicy());
        Assert.Equal(trust, s.Trust);
        Assert.Equal("unchanged", File.ReadAllText(data));
        s.AssertSelection("1.1.0-beta.1", EngineBinarySource.Bundled);
    });

    [Fact]
    public void UninstallUnsealsBeforeUnloadingAndRemovesOnlyTheRecordedTrustAndOwnedFiles() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        Success(s.Installer.OpsAdd("operator1"));
        var shared = layout.BinDir + "/other";
        var unrelatedJob = layout.LaunchDaemonsDir + "/other.plist";
        File.WriteAllText(shared, "shared");
        File.WriteAllText(unrelatedJob, "unrelated");
        File.WriteAllText(layout.UpdaterPlistPath, LaunchdJobRenderer.RenderDetachedUpdaterPlist(layout,
            layout.InstallerSymlinkPath, layout.StateDir));
        // Sandboxes never add trust. Seed a simulated prior installation using the actual generated CA.
        var trust = s.Trust with { InstalledToSystemTrust = true };
        s.Store.WriteCaTrustRecord(trust);
        var count = s.Files.Operations.Count;
        Success(s.Installer.Uninstall(new()));
        var operations = s.Files.Operations.Skip(count).ToArray();
        Assert.Equal("RequestRootLocalUnseal RestoreSystemProxy " + layout.LocalSocketPath, operations[0]);
        Assert.Contains("PlaceFileAtomically 600 root:wheel " + layout.StateDir + "/uninstall-unsealed", operations);
        Assert.Equal("RemoveScopedSystemTrust simulated " + trust.CaSha256Hex,
            Assert.Single(operations, op => op.StartsWith("RemoveScopedSystemTrust ", StringComparison.Ordinal)));
        foreach (var path in new[] { layout.RootPlistPath, layout.DaemonPlistPath, layout.UpdaterPlistPath })
        {
            Assert.Contains($"UnloadServiceJob {Path.GetFileNameWithoutExtension(path)} {path}", operations);
            Assert.False(File.Exists(path));
        }

        Assert.Null(s.Files.ReadLink(layout.BinSymlinkPath));
        Assert.Null(s.Files.ReadLink(layout.InstallerSymlinkPath));
        Assert.False(Directory.Exists(layout.BaseDir));
        Assert.Equal("shared", File.ReadAllText(shared));
        Assert.Equal("unrelated", File.ReadAllText(unrelatedJob));
        Assert.Equal("operator1", Assert.Single(s.Installer.OpsList().Value));
    });

    [Fact]
    public void UninstallRefusesAChangedTrustFingerprintAndCanResumeAfterCorrection() => Rehearse(s =>
    {
        s.Install();
        var original = s.Trust;
        s.Store.WriteCaTrustRecord(original with { CaSha256Hex = new string('0', 64), InstalledToSystemTrust = true });
        Assert.IsType<ValidationFailedError>(s.Installer.Uninstall(new()).Error);
        Assert.True(File.Exists(s.Layout.CaPemPath));
        Assert.DoesNotContain(s.Files.Operations, op => op.StartsWith("RemoveScopedSystemTrust ", StringComparison.Ordinal));
        s.Store.WriteCaTrustRecord(original);
        Success(s.Installer.Uninstall(new()));
        Assert.False(Directory.Exists(s.Layout.BaseDir));
        Assert.DoesNotContain(s.Files.Operations, op => op.StartsWith("RemoveScopedSystemTrust ", StringComparison.Ordinal));
    });

    [Fact]
    public void CliParsesAndPersistsOperatorsPolicyAndOnlyCorrectlyPinnedEngineChanges() => Rehearse(s =>
    {
        Assert.Equal("Installed SwitchBoard 1.0.0 (Stable, DownloadAndNotify).", s.Cli(0, "install", "--release-version", "1.0.0"));
        Assert.False(s.Trust.InstalledToSystemTrust);
        Assert.Empty(s.Cli(0, "ops", "list"));
        s.Cli(0, "ops", "add", "test.user");
        Assert.Equal("test.user", s.Cli(0, "ops", "list"));
        s.Cli(1, "ops", "add", "../bad");
        s.Cli(0, "ops", "remove", "test.user");
        Assert.Empty(s.Cli(0, "ops", "list"));
        Assert.Equal("Stable DownloadAndNotify", s.Cli(0, "update-policy", "show"));
        s.Cli(0, "update-policy", "set", "--channel", "Beta", "--mode", "NotifyOnly");
        s.Cli(2, "update-policy", "set", "--channel", "3", "--mode", "AutoApply");
        s.Cli(2, "update-policy", "set", "--channel", "Alpha", "--mode", "unknown");
        Assert.Equal("Beta NotifyOnly", s.Cli(0, "update-policy", "show"));
        var (path, pin) = s.OverrideFile();
        s.Cli(2, "engine", "set-binary", path);
        Assert.Contains("SecurityViolation", s.Cli(1, "engine", "set-binary", path, "--sha256", new string('0', 64)));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        s.Cli(0, "engine", "set-binary", path, "--sha256", pin);
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);
        Assert.Equal(pin, s.State.Current.Engine.PinnedSha256Hex);
        s.Cli(0, "engine", "reset-binary");
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(s.Release("1.0.0") + "/engine/override-" + pin));
        s.Cli(0, "engine", "set-binary", path, "--sha256", pin);
        Assert.Equal("Upgraded SwitchBoard 1.0.0 -> 1.1.0 (Beta).",
            s.Cli(0, "upgrade", "--release-version", "1.1.0", "--reset-engine-binary"));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(InstallerOrchestrator.Preserved, s.Cli(0, "uninstall"));
    });

    [Fact]
    public void InstallerAcceptsRepeatedOperatorsOnlyOnInstallAndRejectsInvalidListsBeforeGrantingAccess() => Rehearse(s =>
    {
        s.Cli(2, "upgrade", "--operator", "operator1");
        s.Cli(2, "repair", "--operator", "operator1");
        s.Cli(2, "install", "--operator");
        s.Cli(2, "install", "--operator", " ");
        s.Cli(2, "install", "--operator", "--trust-system-ca");
        s.Cli(2, "install", "--trust-system-ca", "--trust-system-ca");
        s.Cli(1, "install", "--operator", "operator1", "--operator", "../bad");
        Assert.Empty(s.Cli(0, "ops", "list"));
        Assert.Equal("Installed SwitchBoard 1.0.0 (Stable, DownloadAndNotify).",
            s.Cli(0, "install", "--operator", "operator1", "--operator", "root", "--trust-system-ca",
                "--operator", "operator2", "--operator", "operator1"));
        Assert.Equal("operator1\noperator2", s.Cli(0, "ops", "list"));
        Assert.False(s.Trust.InstalledToSystemTrust);
    });

    [Fact]
    public void OnlyLiveInstallsWithoutExplicitOperatorsUseSudoAndConsoleDesktopUsers()
    {
        Assert.Equal(["admin"], Program.InstallOperators([], false, "admin"));
        Assert.Equal(["admin", "desktop"], Program.InstallOperators([], false, "admin", "desktop"));
        Assert.Equal(["admin"], Program.InstallOperators([], false, "admin", "admin"));
        Assert.Equal(["desktop"], Program.InstallOperators([], false, "root", "desktop"));
        Assert.Equal(["work"], Program.InstallOperators(["work"], false, "admin", "desktop"));
        Assert.Empty(Program.InstallOperators([], true, "admin", "desktop"));
        Assert.Empty(Program.InstallOperators([], false, "root", "root"));
        Assert.Empty(Program.InstallOperators([], false, " ", null));
        Assert.Empty(Program.InstallOperators([], false, null, null));
    }

    [Fact]
    public void LivePolicyUsesTheCompanionFeedAndSandboxPolicyStaysOffline()
    {
        var now = Clock.GetUtcNow();
        var live = InstallerOrchestrator.DefaultPolicyFor(isSandbox: false, now);
        Assert.Equal("https://alvstw.github.io/SwitchBoard-releases", live.FeedBaseUrl);
        Assert.Equal(ReleaseChannel.Stable, live.Channel);
        Assert.Equal(UpdateMode.DownloadAndNotify, live.Mode);
        Assert.Equal(now, live.UpdatedAtUtc);
        var liveAlpha = InstallerOrchestrator.DefaultPolicyFor(isSandbox: false, now, ReleaseChannel.Alpha);
        Assert.Equal(ReleaseChannel.Alpha, liveAlpha.Channel);
        Assert.Equal("https://alvstw.github.io/SwitchBoard-releases", liveAlpha.FeedBaseUrl);
        Assert.Null(InstallerOrchestrator.DefaultPolicyFor(isSandbox: true, now).FeedBaseUrl);
        Assert.Equal(ReleaseChannel.Beta, InstallerOrchestrator.DefaultPolicyFor(isSandbox: true, now, ReleaseChannel.Beta).Channel);
    }

    [Fact]
    public void LiveInstallAndUpgradeWithoutBundleManifestFailCleanlyWithExitCodeTwo() => Rehearse(s =>
    {
        var missingBase = Path.Combine(s.Layout.RootPrefix, "installed-bin-parent", "bin");
        Directory.CreateDirectory(missingBase);
        var bundleBase = Path.Combine(s.Layout.RootPrefix, "bundle", "bin");
        Directory.CreateDirectory(bundleBase);
        File.WriteAllText(Path.Combine(s.Layout.RootPrefix, "bundle", BundleManifest.FileName), "{}");

        var live = new LiveTrustRehearsalSystem(s.Layout.RootPrefix);
        Assert.Null(Program.MissingLiveSourceMessage("upgrade", isSandbox: true, isPlan: false, sourcePath: null,
            live.IsExternalRegularFile, missingBase));
        Assert.Null(Program.MissingLiveSourceMessage("upgrade", isSandbox: false, isPlan: true, sourcePath: null,
            live.IsExternalRegularFile, missingBase));
        Assert.Null(Program.MissingLiveSourceMessage("upgrade", isSandbox: false, isPlan: false, sourcePath: "/tmp/x.zip",
            live.IsExternalRegularFile, missingBase));
        Assert.Null(Program.MissingLiveSourceMessage("upgrade", isSandbox: false, isPlan: false, sourcePath: null,
            live.IsExternalRegularFile, bundleBase));

        var stdout = Console.Out;
        var stderr = Console.Error;
        try
        {
            using var errUpgrade = new StringWriter();
            using var outUpgrade = new StringWriter();
            Console.SetOut(outUpgrade);
            Console.SetError(errUpgrade);
            Assert.Equal(2, Program.Run(["upgrade"], _ => live, missingBase));
            Assert.Equal(ReleaseStaging.MissingSourceMessage(isUpgrade: true) + Environment.NewLine, errUpgrade.ToString());
            Assert.Empty(outUpgrade.ToString());

            using var errInstall = new StringWriter();
            using var outInstall = new StringWriter();
            Console.SetOut(outInstall);
            Console.SetError(errInstall);
            Assert.Equal(2, Program.Run(["install"], _ => live, missingBase));
            Assert.Equal(ReleaseStaging.MissingSourceMessage(isUpgrade: false) + Environment.NewLine, errInstall.ToString());
            Assert.Empty(outInstall.ToString());
        }
        finally
        {
            Console.SetOut(stdout);
            Console.SetError(stderr);
        }

        Assert.Empty(live.Operations);

        // Orchestrator path also returns InvalidValueError instead of overlap/errno-2 when called directly.
        s.Install();
        var liveAfterInstall = new LiveTrustRehearsalSystem(s.Layout.RootPrefix);
        var orchestratorError = new InstallerOrchestrator(liveAfterInstall, Clock).Upgrade(new(SourcePath: null)).Error;
        Assert.IsType<InvalidValueError>(orchestratorError);
        Assert.Equal("VerifySignedReleaseManifest: " + ReleaseStaging.MissingSourceMessage(isUpgrade: true),
            orchestratorError.Message);
    });

    [Fact]
    public void UpgradeSummaryReportsTransitionChannelServicesAndToleratesReadbackFailure() => Rehearse(s =>
    {
        s.Install();
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Alpha, UpdateMode.DownloadAndNotify));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        var live = new LiveTrustRehearsalSystem(s.Layout.RootPrefix);
        var liveInstaller = new InstallerOrchestrator(live, Clock);
        var summaryDefault = liveInstaller.FormatUpgradeSummary(new(TrustSystemCa: false));
        Assert.Equal(
            "Upgraded SwitchBoard 1.0.0 -> 1.1.0 (Alpha)." + Environment.NewLine +
            "Services: com.switchboard.root (running), com.switchboard.daemon (running, HTTPS verified).",
            summaryDefault);

        var summaryTrust = liveInstaller.FormatUpgradeSummary(new(TrustSystemCa: true));
        Assert.Equal(
            summaryDefault + Environment.NewLine + "System TLS trust enabled for switchboard.localhost.",
            summaryTrust);

        // Summary readback failure after committed upgrade must not turn exit code non-zero.
        var failSummary = false;
        var sawCommit = false;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path.EndsWith("/state/release-state.json", StringComparison.Ordinal))
            {
                sawCommit = true;
            }
        };
        s.Files.BeforeReadFileAction = path =>
        {
            if (failSummary && sawCommit && path.EndsWith("/state/update-policy.json", StringComparison.Ordinal))
            {
                throw new IOException("Simulated summary readback failure.");
            }
        };
        failSummary = true;
        var stdout = Console.Out;
        var stderr = Console.Error;
        string cliOutput;
        string cliError;
        try
        {
            using var capturedOut = new StringWriter();
            using var capturedErr = new StringWriter();
            Console.SetOut(capturedOut);
            Console.SetError(capturedErr);
            Assert.Equal(0, Program.Run(["upgrade", "--sandbox-root", s.Layout.RootPrefix, "--release-version", "1.2.0"], _ => s.Files));
            cliOutput = capturedOut.ToString();
            cliError = capturedErr.ToString();
        }
        finally
        {
            Console.SetOut(stdout);
            Console.SetError(stderr);
        }

        Assert.Empty(cliOutput);
        Assert.Empty(cliError);
        Assert.Equal("1.2.0", s.State.Current.Version);
    });

    [Fact]
    public void RepairRecreatesMissingSandboxPolicyWithoutEnablingTheFeed() => Rehearse(s =>
    {
        s.Install();
        File.Delete(s.Layout.UpdatePolicyPath);
        Success(s.Installer.Repair(new()));
        Assert.Equal(UpdatePolicy.CreateDefault(Clock.GetUtcNow()), s.Store.ReadUpdatePolicy());
    });

    [Fact]
    public void UpdatePolicyPreservesReplacesAndClearsThePinnedFeed() => Rehearse(s =>
    {
        s.Install();
        const string feed = "https://example.github.io/switchboard-releases";
        const string other = "https://updates.example.org";
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Stable, UpdateMode.NotifyOnly, feed + "/"));
        Assert.Equal(feed, s.Store.ReadUpdatePolicy()?.FeedBaseUrl);
        Success(s.Installer.UpdatePolicySet(ReleaseChannel.Beta, UpdateMode.Disabled));
        Assert.Equal($"Beta Disabled {feed}", s.Cli(0, "update-policy", "show"));
        s.Cli(0, "update-policy", "set", "--channel", "Alpha", "--mode", "NotifyOnly", "--feed-url", other);
        Assert.Equal(other, s.Installer.UpdatePolicyShow().Value.FeedBaseUrl);
        s.Cli(2, "update-policy", "set", "--channel", "Stable", "--mode", "Disabled", "--feed-url", feed, "--clear-feed-url");
        s.Cli(1, "update-policy", "set", "--channel", "Stable", "--mode", "Disabled", "--feed-url", "http://example.org");
        Assert.IsType<InvalidValueError>(s.Installer.UpdatePolicySet(ReleaseChannel.Stable, UpdateMode.Disabled, feed, true).Error);
        Assert.Equal($"Alpha NotifyOnly {other}", s.Cli(0, "update-policy", "show"));
        s.Cli(0, "update-policy", "set", "--channel", "Stable", "--mode", "NotifyOnly", "--clear-feed-url");
        Assert.Null(s.Store.ReadUpdatePolicy()?.FeedBaseUrl);
        Assert.Equal("Stable NotifyOnly", s.Cli(0, "update-policy", "show"));
    });

    [Fact]
    public void FreshInstallRefusesLeftoverLegacyLaunchdJobs() => Rehearse(s =>
    {
        var launchdDir = Path.GetDirectoryName(s.Layout.RootPlistPath)!;
        Directory.CreateDirectory(launchdDir);
        File.WriteAllText(Path.Combine(launchdDir, "local.switchboard.daemon.plist"), "<plist/>");
        var failure = s.Installer.Install(new());
        Assert.True(failure.IsFailure);
        Assert.Contains("legacy", failure.Error.Message, StringComparison.OrdinalIgnoreCase);
    });

    [Fact]
    public void ExternalSourceRequiresAPinnedSignatureAndEveryPlacedBinaryMustMatchIt() => Rehearse(s =>
    {
        s.Install();
        var first = s.State.Current;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var options = s.SignedSource(key, "1.1.0", null);
        Assert.IsType<SecurityViolationError>(s.Installer.Upgrade(options).Error);
        var authenticated = s.WithTrust(key);
        var root = options.SourcePath + "/bin/switchboard-root";
        var original = File.ReadAllBytes(root);
        File.AppendAllText(root, "altered");
        Assert.IsType<SecurityViolationError>(authenticated.Upgrade(options).Error);
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        Assert.Equal(first, s.State.Current);
        File.WriteAllBytes(root, original);
        Success(authenticated.Upgrade(options));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void PlacementRejectsASymlinkInTheSandboxParentAndLeavesItsTargetUntouched() => Rehearse(s =>
    {
        Directory.CreateDirectory(s.Layout.RootPrefix);
        var target = Directory.CreateDirectory(s.Layout.RootPrefix + "/unrelated");
        Directory.CreateSymbolicLink(s.Layout.RootPrefix + "/Library", target.FullName);
        Assert.IsType<UnavailableError>(s.Installer.Install(new()).Error);
        Assert.Empty(target.EnumerateFileSystemInfos());
    });

    [Fact]
    public void FreshInstallOfPrereleaseInitializesNaturalChannelAndEnforcesUpgrades() => Rehearse(s =>
    {
        Assert.IsType<ForbiddenError>(s.Installer.Install(new(Version: "1.0.0-alpha.2-dev.20261215T000000Z")).Error);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var externalSource = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-alpha";
        var options = s.SignedSource(key, "1.0.0-alpha.2", null, sourceDir: externalSource,
            oldestUpgradable: "1.0.0-alpha.2", includeDashboard: true);
        var authenticated = s.WithTrust(key);
        Success(authenticated.Install(options));
        s.AssertSelection("1.0.0-alpha.2", EngineBinarySource.Bundled);
        Assert.Equal(ReleaseChannel.Alpha, s.Store.ReadUpdatePolicy()?.Channel);
        Assert.Null(s.Store.ReadUpdatePolicy()?.FeedBaseUrl);
        Assert.True(File.Exists(s.Release("1.0.0-alpha.2") + "/dashboard/index.html"));

        File.Delete(s.Layout.UpdatePolicyPath);
        Success(authenticated.Repair(new()));
        Assert.Equal(ReleaseChannel.Alpha, s.Store.ReadUpdatePolicy()?.Channel);

        Success(authenticated.UpdatePolicySet(ReleaseChannel.Beta, UpdateMode.DownloadAndNotify));
        var alphaNext = s.SignedSource(key, "1.0.0-alpha.3", null, sourceDir: externalSource + "-next",
            oldestUpgradable: "1.0.0-alpha.2");
        Assert.IsType<ForbiddenError>(authenticated.Upgrade(alphaNext).Error);
        var betaNext = s.SignedSource(key, "1.0.0-beta.1", null, sourceDir: externalSource + "-beta",
            oldestUpgradable: "1.0.0-alpha.2");
        Success(authenticated.Upgrade(betaNext));
        s.AssertSelection("1.0.0-beta.1", EngineBinarySource.Bundled);
    });

    [Fact]
    public void ExternalSignedSourceOutsideSandboxUsesCompiledTrustAndRefusesSymlinks() => Rehearse(s =>
    {
        using var untrustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var externalSource = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-untrusted";
        var options = s.SignedSource(untrustedKey, "1.0.0-alpha.2", null, sourceDir: externalSource,
            oldestUpgradable: "1.0.0-alpha.2");
        var untrustedFailure = s.Installer.Install(options);
        Assert.IsType<SecurityViolationError>(untrustedFailure.Error);
        Assert.DoesNotContain("No pinned release signing key", untrustedFailure.Error.Message, StringComparison.Ordinal);

        var symlinkedSource = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-symlink";
        var symlinkOptions = s.SignedSource(untrustedKey, "1.0.0-alpha.2", null, sourceDir: symlinkedSource,
            oldestUpgradable: "1.0.0-alpha.2");
        var realRoot = symlinkedSource + "/bin/switchboard-root";
        var movedRoot = symlinkedSource + "/bin/switchboard-root.real";
        File.Move(realRoot, movedRoot);
        File.CreateSymbolicLink(realRoot, movedRoot);
        Assert.IsType<UnavailableError>(s.WithTrust(untrustedKey).Install(symlinkOptions).Error);
        Assert.False(Directory.Exists(s.Release("1.0.0-alpha.2")));

        Success(s.Installer.Install(new(Version: "1.0.0")));
        var externalOverride = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-engine";
        File.WriteAllText(externalOverride, "inert external override");
        var overridePin = Hash(externalOverride);
        Success(s.Installer.EngineSetBinary(externalOverride, overridePin));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);

        var externalOverride2 = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-engine-2";
        File.WriteAllText(externalOverride2, "second inert external override");
        var symlinkOverride = Path.GetDirectoryName(s.Layout.RootPrefix)! + "/external-engine-link";
        File.CreateSymbolicLink(symlinkOverride, externalOverride2);
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(symlinkOverride, Hash(externalOverride2)).Error);
    });


    [Fact]
    public void UpgradeAndRepairSucceedAndCleanUpLegacyMismatchedProvenanceAndStagingJournal() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        var legacyProvenance = layout.StateDir + "/release-provenance.json";
        var legacyJournal = layout.StateDir + "/staging-journal.json";
        var bogusProvenance = """{"schemaVersion":1,"current":{"version":"1.0.0","rootDevice":999999,"rootInode":1}}""";
        var bogusJournal = """{"schemaVersion":1,"version":"1.0.0","rootDevice":999999,"rootInode":1}""";

        File.WriteAllText(legacyProvenance, bogusProvenance);
        File.WriteAllText(legacyJournal, bogusJournal);
        File.SetUnixFileMode(legacyProvenance, (UnixFileMode)Modes.PublicFile);
        File.SetUnixFileMode(legacyJournal, (UnixFileMode)Modes.PublicFile);

        var upgradePlan = s.Installer.Plan(InstallOperation.Upgrade, new(Version: "1.1.0")).Value;
        Assert.Contains("Remove legacy state/release-provenance.json after successful verification.", upgradePlan);
        Assert.Contains("Remove legacy state/staging-journal.json after successful verification.", upgradePlan);

        var beforeUpgradeOps = s.Files.Operations.Count;
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var upgradeOps = s.Files.Operations.Skip(beforeUpgradeOps).ToList();
        var grant = upgradeOps.IndexOf("EnsureDirectory 750 root:_switchboard " + layout.StateDir);
        Assert.True(grant >= 0);
        Assert.Contains("EnsurePrivateFile 600 root:wheel " + legacyProvenance, upgradeOps.Take(grant));
        Assert.Contains("EnsurePrivateFile 600 root:wheel " + legacyJournal, upgradeOps.Take(grant));
        Assert.False(File.Exists(legacyProvenance));
        Assert.False(File.Exists(legacyJournal));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.LaunchdDigestsPath));
        var upgradeDigests = Assert.IsType<LaunchdDigests>(s.Store.ReadLaunchdDigests());
        Assert.Equal("1.1.0", upgradeDigests.Current.Version);
        Assert.Equal(Hash(s.SavedJob("1.1.0", layout.RootPlistPath)), upgradeDigests.Current.RootPlistSha256Hex);
        Assert.Equal(Hash(s.SavedJob("1.1.0", layout.DaemonPlistPath)), upgradeDigests.Current.DaemonPlistSha256Hex);
        Assert.Equal("1.0.0", upgradeDigests.Previous!.Version);
        Assert.Equal(Hash(s.SavedJob("1.0.0", layout.RootPlistPath)), upgradeDigests.Previous.RootPlistSha256Hex);
        Assert.Equal(Hash(s.SavedJob("1.0.0", layout.DaemonPlistPath)), upgradeDigests.Previous.DaemonPlistSha256Hex);

        File.WriteAllText(legacyProvenance, bogusProvenance);
        File.WriteAllText(legacyJournal, bogusJournal);
        File.SetUnixFileMode(legacyProvenance, (UnixFileMode)Modes.PublicFile);
        File.SetUnixFileMode(legacyJournal, (UnixFileMode)Modes.PublicFile);
        var beforeRepairOps = s.Files.Operations.Count;
        Success(s.Installer.Repair(new()));
        var repairOps = s.Files.Operations.Skip(beforeRepairOps).ToList();
        var repairGrant = repairOps.IndexOf("EnsureDirectory 750 root:_switchboard " + layout.StateDir);
        Assert.True(repairGrant >= 0);
        Assert.Contains("EnsurePrivateFile 600 root:wheel " + legacyProvenance, repairOps.Take(repairGrant));
        Assert.Contains("EnsurePrivateFile 600 root:wheel " + legacyJournal, repairOps.Take(repairGrant));
        Assert.False(File.Exists(legacyProvenance));
        Assert.False(File.Exists(legacyJournal));

        File.WriteAllText(legacyProvenance, bogusProvenance);
        File.WriteAllText(legacyJournal, bogusJournal);
        Success(s.Installer.Rollback(new()));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(legacyProvenance));
        Assert.False(File.Exists(legacyJournal));
    });

    [Fact]
    public void ExclusiveReleasesOwnershipPrunesStaleVersionsStagingLeftoversAndSymlinksSafely() => Rehearse(s =>
    {
        s.Install();
        var staleVersion = s.Release("0.9.0");
        s.PopulateUnjournaledReleaseDir("0.9.0", includeTempFile: true, includeDashboard: true);
        var leftoverStaging = s.Layout.ReleasesDir + "/.staging-deadbeef";
        var leftoverRemoving = s.Layout.ReleasesDir + "/.removing-deadbeef";
        Directory.CreateDirectory(leftoverStaging);
        File.WriteAllText(leftoverStaging + "/partial", "leftover");
        Directory.CreateDirectory(leftoverRemoving);
        File.WriteAllText(leftoverRemoving + "/partial", "leftover");

        var externalCanary = Path.GetDirectoryName(s.Layout.BaseDir)! + "/external-canary.txt";
        File.WriteAllText(externalCanary, "untouched");
        var releaseSymlink = s.Layout.ReleasesDir + "/external-link";
        File.CreateSymbolicLink(releaseSymlink, externalCanary);

        // Simulate a crashed prior upgrade leaving releases/1.1.0 behind before release-state.json updated.
        s.PopulateUnjournaledReleaseDir("1.1.0", includeTempFile: true);

        var upgradePlan = s.Installer.Plan(InstallOperation.Upgrade, new(Version: "1.1.0")).Value;
        Assert.Contains("Remove unreferenced releases/0.9.0 after successful verification.", upgradePlan);
        Assert.Contains("Remove unreferenced releases/.staging-deadbeef after successful verification.", upgradePlan);
        Assert.Contains("Remove unreferenced releases/.removing-deadbeef after successful verification.", upgradePlan);
        Assert.Contains("Remove unreferenced releases/external-link after successful verification.", upgradePlan);

        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(staleVersion));
        Assert.False(Directory.Exists(leftoverStaging));
        Assert.False(Directory.Exists(leftoverRemoving));
        Assert.False(File.Exists(releaseSymlink));
        Assert.True(File.Exists(externalCanary));
        Assert.Equal("untouched", File.ReadAllText(externalCanary));

        // A stray symlink sitting directly at releases/<targetVersion> must be unlinked without following its target.
        var targetSymlink = s.Release("1.2.0");
        File.CreateSymbolicLink(targetSymlink, externalCanary);
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.True(Directory.Exists(targetSymlink));
        Assert.True(File.Exists(externalCanary));
        Assert.Equal("untouched", File.ReadAllText(externalCanary));
    });

    [Fact]
    public void EngineChangeRunsOfflineValidationEvenWithSymlinkedActiveConfigAndRejectsIncompatibleConfig() => Rehearse(s =>
    {
        s.Install();
        var revDir = s.Layout.EngineRevisionsDir + "/rev-1";
        Directory.CreateDirectory(revDir);
        var revConfig = revDir + "/config.yaml";
        File.WriteAllText(revConfig, "mixed-port: 7890\n");
        File.CreateSymbolicLink(s.Layout.ActiveConfigPath, s.Files.PhysicalPath(revConfig));

        var (overridePath, overridePin) = s.OverrideFile();
        var beforeOps = s.Files.Operations.Count;
        Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);
        Assert.Contains(s.Files.Operations.Skip(beforeOps), op =>
            op.StartsWith("VerifyEngineConfigOffline ", StringComparison.Ordinal) &&
            op.Contains("/override-" + overridePin, StringComparison.Ordinal));

        s.Files.RejectConfiguration = true;
        var beforeReset = s.State;
        Assert.IsType<UnavailableError>(s.Installer.EngineResetBinary().Error);
        Assert.Equal(beforeReset, s.State);
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);

        var secondOverride = s.Layout.RootPrefix + "/second-engine";
        File.WriteAllText(secondOverride, "second inert override");
        var secondPin = Hash(secondOverride);
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(secondOverride, secondPin).Error);
        Assert.Equal(beforeReset, s.State);
        Assert.False(File.Exists(s.Release("1.0.0") + "/engine/override-" + secondPin));
    });

    [Fact]
    public void SavedLaunchdPlistDigestsAreRecordedVerifiedAcrossUpgradeRollbackAndUpdatedByRepair() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.LaunchdDigestsPath));
        var initialDigests = Assert.IsType<LaunchdDigests>(s.Store.ReadLaunchdDigests());
        Assert.Equal("1.0.0", initialDigests.Current.Version);
        Assert.Equal(Hash(s.SavedJob("1.0.0", layout.RootPlistPath)), initialDigests.Current.RootPlistSha256Hex);
        Assert.Equal(Hash(s.SavedJob("1.0.0", layout.DaemonPlistPath)), initialDigests.Current.DaemonPlistSha256Hex);

        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var root11 = s.SavedJob("1.1.0", layout.RootPlistPath);
        var daemon10 = s.SavedJob("1.0.0", layout.DaemonPlistPath);
        var origRoot11 = File.ReadAllBytes(root11);
        var origDaemon10 = File.ReadAllBytes(daemon10);

        // Even when live and saved plists drift together, the recorded SHA-256 in launchd-digests.json blocks upgrade and engine changes.
        var tamperedRoot11 = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(origRoot11) + "<!-- tampered -->\n");
        File.WriteAllBytes(root11, tamperedRoot11);
        File.WriteAllBytes(layout.RootPlistPath, tamperedRoot11);
        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        var (overridePath, overridePin) = s.OverrideFile();
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, overridePin).Error);
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Tampering with Previous's saved plist blocks rollback.
        File.WriteAllBytes(daemon10, Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(origDaemon10) + "<!-- tampered -->\n"));
        Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Repair restores Current's saved plists, repairs a drifted release directory mode, and updates launchd-digests.json.
        File.SetUnixFileMode(s.Release("1.1.0"), (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.Repair(new()));
        Assert.Equal((UnixFileMode)Modes.PublicDir, File.GetUnixFileMode(s.Release("1.1.0")));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(layout.LaunchdDigestsPath));
        var repairedDigests = Assert.IsType<LaunchdDigests>(s.Store.ReadLaunchdDigests());
        Assert.Equal(Hash(root11), repairedDigests.Current.RootPlistSha256Hex);
        Assert.Equal(Hash(s.SavedJob("1.1.0", layout.DaemonPlistPath)), repairedDigests.Current.DaemonPlistSha256Hex);

        // Valid engine change keeps launchd-digests.json aligned.
        Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        Assert.Equal(repairedDigests, s.Store.ReadLaunchdDigests());

        File.WriteAllBytes(daemon10, origDaemon10);
        Success(s.Installer.Rollback(new()));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void ReleaseStateMatchesAlpha12StrictSchemaAcrossAllLifecycleOperations() => Rehearse(s =>
    {
        s.Install();
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);

        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);

        Success(s.Installer.Repair(new()));
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);

        var (overridePath, overridePin) = s.OverrideFile();
        Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);

        Success(s.Installer.Rollback(new()));
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);
    });

    [Fact]
    public void RollbackToPreAlpha13DeletesLaunchdDigestsWhileRollbackToAlpha13OrLaterUpdatesThem() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);

        Success(installer.Install(s.SignedSource(key, "1.0.0-alpha.12", 7, oldestUpgradable: "1.0.0-alpha.12")));
        Assert.True(File.Exists(s.Layout.LaunchdDigestsPath));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(s.Layout.LaunchdDigestsPath));

        Success(installer.Upgrade(s.SignedSource(key, "1.0.0-alpha.13", 8, oldestUpgradable: "1.0.0-alpha.12")));
        var upgradedDigests = Assert.IsType<LaunchdDigests>(s.Store.ReadLaunchdDigests());
        Assert.Equal("1.0.0-alpha.13", upgradedDigests.Current.Version);
        Assert.Equal("1.0.0-alpha.12", upgradedDigests.Previous!.Version);

        Success(installer.Rollback(new()));
        s.AssertSelection("1.0.0-alpha.12", EngineBinarySource.Bundled);
        Assert.False(File.Exists(s.Layout.LaunchdDigestsPath));
        AssertAlpha12ReleaseStateSchema(s.Layout.ReleaseStatePath);

        Success(installer.Upgrade(s.SignedSource(key, "1.0.0-alpha.13", 9, oldestUpgradable: "1.0.0-alpha.12")));
        Success(installer.Upgrade(s.SignedSource(key, "1.0.0-alpha.14", 10, oldestUpgradable: "1.0.0-alpha.12")));
        Success(installer.Rollback(new()));
        s.AssertSelection("1.0.0-alpha.13", EngineBinarySource.Bundled);
        var rolledBackDigests = Assert.IsType<LaunchdDigests>(s.Store.ReadLaunchdDigests());
        Assert.Equal("1.0.0-alpha.13", rolledBackDigests.Current.Version);
        Assert.Equal("1.0.0-alpha.14", rolledBackDigests.Previous!.Version);
    });

    [Fact]
    public void ExternalSignedUpgradeAndZipUpgradePruneDsStoreAndSymlinksInReleasesWithoutOverlapError() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        Success(installer.Install(s.SignedSource(key, "1.0.0", 7)));

        var externalCanary = Path.GetDirectoryName(s.Layout.BaseDir)! + "/external-canary.txt";
        File.WriteAllText(externalCanary, "untouched");

        var dsStore = s.Layout.ReleasesDir + "/.DS_Store";
        var strayLink = s.Layout.ReleasesDir + "/stray-link";
        File.WriteAllText(dsStore, "finder");
        File.CreateSymbolicLink(strayLink, externalCanary);
        var targetFile = s.Release("1.1.0");
        File.WriteAllText(targetFile, "stray regular file");

        Assert.True(s.Files.ExternalPathOverlapsDirectory(dsStore, dsStore));
        if (Directory.Exists("/System/Volumes/Data" + s.Layout.BaseDir))
        {
            Assert.True(s.Files.ExternalPathOverlapsDirectory(dsStore, "/System/Volumes/Data" + dsStore));
        }

        Success(installer.Upgrade(s.SignedSource(key, "1.1.0", 8)));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(dsStore));
        Assert.False(File.Exists(strayLink));
        Assert.True(Directory.Exists(targetFile));
        Assert.Equal("untouched", File.ReadAllText(externalCanary));

        File.WriteAllText(dsStore, "finder again");
        File.CreateSymbolicLink(strayLink, externalCanary);
        var targetLink = s.Release("1.2.0");
        File.CreateSymbolicLink(targetLink, externalCanary);
        var zipPath = s.SignedZip(key, "1.2.0", 9, wrappedInRootFolder: true, includeDashboard: false, includeDocs: false);

        Success(installer.Upgrade(new(SourcePath: zipPath)));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.False(File.Exists(dsStore));
        Assert.False(File.Exists(strayLink));
        Assert.True(Directory.Exists(targetLink));
        Assert.Equal("untouched", File.ReadAllText(externalCanary));
    });

    private static void AssertAlpha12ReleaseStateSchema(string releaseStatePath)
    {
        var bytes = File.ReadAllBytes(releaseStatePath);
        var text = Encoding.UTF8.GetString(bytes);
        Assert.DoesNotContain("rootPlistSha256Hex", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("daemonPlistSha256Hex", text, StringComparison.OrdinalIgnoreCase);

        using var document = JsonDocument.Parse(bytes);
        var root = document.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        string[] allowedRoot = ["schemaVersion", "current", "previous", "installedAtUtc", "lastManifestSequence"];
        foreach (var property in root.EnumerateObject())
        {
            Assert.Contains(property.Name, allowedRoot);
        }

        AssertSlot(root.GetProperty("current"));
        if (root.TryGetProperty("previous", out var previous) && previous.ValueKind != JsonValueKind.Null)
        {
            AssertSlot(previous);
        }

        static void AssertSlot(JsonElement slot)
        {
            Assert.Equal(JsonValueKind.Object, slot.ValueKind);
            string[] allowedSlot = ["version", "artifact", "engine"];
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in slot.EnumerateObject())
            {
                Assert.Contains(property.Name, allowedSlot);
                Assert.True(seen.Add(property.Name));
            }

            Assert.Equal(3, seen.Count);
        }
    }

    [Fact]
    public void AbandonedEngineOverridesAreReportedByPlanAndCleanedOnRepairAndUpgrade() => Rehearse(s =>
    {
        s.Install();
        var (overridePath, activePin) = s.OverrideFile();
        Success(s.Installer.EngineSetBinary(overridePath, activePin));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);

        var abandonedPin = new string('a', 64);
        var abandoned10 = s.Release("1.0.0") + "/engine/override-" + abandonedPin;
        File.WriteAllText(abandoned10, "abandoned override");

        var repairPlan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Contains($"Remove abandoned override 1.0.0/engine/override-{abandonedPin} during repair.", repairPlan);
        Assert.DoesNotContain($"override-{activePin}", repairPlan);

        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(abandoned10));
        Assert.True(File.Exists(s.Release("1.0.0") + "/engine/override-" + activePin));

        File.WriteAllText(abandoned10, "abandoned override again");
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        Assert.False(File.Exists(abandoned10));
        Assert.True(File.Exists(s.Release("1.0.0") + "/engine/override-" + activePin));
        Assert.True(File.Exists(s.Release("1.1.0") + "/engine/override-" + activePin));

        Success(s.Installer.EngineResetBinary());
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(s.Release("1.1.0") + "/engine/override-" + activePin));
    });

    [Fact]
    public void PostCommitCleanupAndVerificationErrorsReportCommittedRelease() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));

        var legacyJournal = s.Layout.StateDir + "/staging-journal.json";
        File.WriteAllText(legacyJournal, "{}");
        s.Files.FailNextLegacyJournalDelete = true;
        var cleanupError = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("SwitchBoard 1.1.0 is active and committed", cleanupError.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit cleanup did not finish", cleanupError.Message, StringComparison.Ordinal);
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.True(File.Exists(legacyJournal));

        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(legacyJournal));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        s.Files.CorruptReleaseStateAfterNextCommitWrite = true;
        var verifyError = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("SwitchBoard 1.2.0 is active and committed", verifyError.Message, StringComparison.Ordinal);
        Assert.Equal(s.Release("1.2.0"), s.Files.ReadLink(s.Layout.CurrentLinkPath));
    });

    [Theory]
    [InlineData("relative", "1.0.0")]
    [InlineData("relative", "1.1.0")]
    [InlineData("trailing-slash", "1.0.0")]
    [InlineData("trailing-slash", "1.1.0")]
    [InlineData("dangling", "1.0.0")]
    [InlineData("dangling", "1.1.0")]
    [InlineData("canonical", "1.0.0")]
    [InlineData("canonical", "1.1.0")]
    [InlineData("plist", "1.0.0")]
    [InlineData("plist", "1.1.0")]
    [InlineData("loaded-root", "1.0.0")]
    [InlineData("loaded-root", "1.1.0")]
    [InlineData("indeterminate-daemon", "1.0.0")]
    [InlineData("indeterminate-daemon", "1.1.0")]
    public void FreshInstallRefusesHazardsWhetherTargetSlotExistsOrIsAbsent(string hazard, string installVersion) => Rehearse(s =>
    {
        s.PopulateUnjournaledReleaseDir("1.0.0");
        string? expectedLink = null;
        switch (hazard)
        {
            case "relative":
                expectedLink = "releases/1.0.0";
                Directory.CreateSymbolicLink(s.Layout.CurrentLinkPath, expectedLink);
                break;
            case "trailing-slash":
                expectedLink = s.Release("1.0.0") + "/";
                Directory.CreateSymbolicLink(s.Layout.CurrentLinkPath, expectedLink);
                break;
            case "dangling":
                expectedLink = s.Release("0.9.0");
                Directory.CreateSymbolicLink(s.Layout.CurrentLinkPath, expectedLink);
                break;
            case "canonical":
                expectedLink = s.Release("1.0.0");
                Directory.CreateSymbolicLink(s.Layout.CurrentLinkPath, expectedLink);
                break;
            case "plist":
                Directory.CreateDirectory(s.Layout.LaunchDaemonsDir);
                File.WriteAllText(s.Layout.RootPlistPath, "<plist/>");
                break;
            case "loaded-root":
                s.Files.PresenceOverrides[LaunchdJobRenderer.RootLabel] = ServiceJobPresence.Loaded;
                break;
            case "indeterminate-daemon":
                s.Files.PresenceOverrides[LaunchdJobRenderer.DaemonLabel] = ServiceJobPresence.Indeterminate;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(hazard));
        }

        Assert.IsType<UnavailableError>(s.Installer.Install(new(Version: installVersion)).Error);
        Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard"));
        Assert.Equal(expectedLink, s.Files.ReadLink(s.Layout.CurrentLinkPath));
        Assert.Null(s.Store.ReadReleaseState());
    });

    [Fact]
    public void OverlappingSourcesIncludingFirmlinksAreRefusedAndCleanedOnlyOnSeparateSourceOperations() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        Success(installer.Install(s.SignedSource(key, "1.0.0", 7)));

        // Unpacked source placed directly inside releases/1.1.0 must be refused with every file intact,
        // including via trailing slash, case-variant spelling, /tmp alias, and macOS /System/Volumes/Data firmlink.
        var unpackedAtTarget = s.Release("1.1.0");
        s.SignedSource(key, "1.1.0", 8, sourceDir: unpackedAtTarget);
        var manifestBefore = File.ReadAllBytes(unpackedAtTarget + "/" + BundleManifest.FileName);
        var rootBinBefore = File.ReadAllBytes(unpackedAtTarget + "/bin/switchboard-root");

        var variants = new List<string>
        {
            unpackedAtTarget,
            unpackedAtTarget + "/",
            unpackedAtTarget.Replace("/releases/", "/RELEASES/", StringComparison.Ordinal),
        };
        if (unpackedAtTarget.StartsWith("/private/tmp/", StringComparison.Ordinal) ||
            unpackedAtTarget.StartsWith("/private/var/", StringComparison.Ordinal))
        {
            variants.Add(unpackedAtTarget["/private".Length..]);
            if (Directory.Exists("/System/Volumes/Data/private/tmp"))
            {
                variants.Add("/System/Volumes/Data" + unpackedAtTarget);
            }
        }

        foreach (var variant in variants)
        {
            Assert.IsType<InvalidValueError>(installer.Upgrade(new(SourcePath: variant)).Error);
            Assert.Equal(manifestBefore, File.ReadAllBytes(unpackedAtTarget + "/" + BundleManifest.FileName));
            Assert.Equal(rootBinBefore, File.ReadAllBytes(unpackedAtTarget + "/bin/switchboard-root"));
        }

        // A signed zip placed inside an unrelated release slot must also be refused via direct and firmlink paths.
        var zipPath = s.SignedZip(key, "1.2.0", 9, wrappedInRootFolder: true, includeDashboard: false, includeDocs: false);
        var orphanZipDir = s.Release("1.1.5");
        Directory.CreateDirectory(orphanZipDir);
        var nestedZip = orphanZipDir + "/release.zip";
        File.Copy(zipPath, nestedZip);
        var nestedZipBytes = File.ReadAllBytes(nestedZip);

        var zipVariants = new List<string> { nestedZip };
        if (Directory.Exists("/System/Volumes/Data/private/tmp") &&
            nestedZip.StartsWith("/private/", StringComparison.Ordinal))
        {
            zipVariants.Add("/System/Volumes/Data" + nestedZip);
        }

        foreach (var variant in zipVariants)
        {
            Assert.IsType<InvalidValueError>(installer.Upgrade(new(SourcePath: variant)).Error);
            Assert.Equal(nestedZipBytes, File.ReadAllBytes(nestedZip));
        }

        // Verify inverse containment (parent of releases/) and disjoint firmlink siblings directly.
        if (Directory.Exists("/System/Volumes/Data" + s.Layout.BaseDir))
        {
            Assert.True(s.Files.ExternalPathOverlapsDirectory(s.Layout.ReleasesDir, "/System/Volumes/Data" + s.Layout.BaseDir));
            Assert.False(s.Files.ExternalPathOverlapsDirectory(s.Layout.ReleasesDir, "/System/Volumes/Data" + zipPath));
        }

        // Detached updater handoff under BaseDir/scratch (sibling of releases/) remains allowed.
        var scratchSource = s.Layout.BaseDir + "/scratch";
        s.SignedSource(key, "1.1.9", 11, sourceDir: scratchSource);
        Assert.False(s.Files.ExternalPathOverlapsDirectory(s.Layout.ReleasesDir, scratchSource));

        // Under exclusive releases/ ownership, subsequent non-overlapping repair and upgrades remove unreferenced entries.
        Success(installer.Repair(new()));
        Assert.False(Directory.Exists(unpackedAtTarget));
        Assert.False(Directory.Exists(orphanZipDir));

        Success(installer.Upgrade(new(SourcePath: zipPath)));
        Success(installer.Upgrade(s.SignedSource(key, "1.3.0", 10)));
        s.AssertSelection("1.3.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
    });

    [Fact]
    public void InterruptedUninstallResumesWithoutUnsealOnlyWhenRootAbsenceIsConfirmed() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;

        s.Files.FailUnloadAfterBootoutForLabel = LaunchdJobRenderer.RootLabel;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(File.Exists(layout.RootPlistPath));
        Assert.True(File.Exists(layout.StateDir + "/uninstall-unsealed"));
        Assert.Equal(ServiceJobPresence.Absent, s.Files.CheckServiceJobPresence(LaunchdJobRenderer.RootLabel));

        s.Files.FailUnloadAfterBootoutForLabel = null;
        s.Files.FailUnseal = true;

        s.Files.PresenceOverrides[LaunchdJobRenderer.RootLabel] = ServiceJobPresence.Indeterminate;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(Directory.Exists(layout.BaseDir));

        s.Files.PresenceOverrides[LaunchdJobRenderer.RootLabel] = ServiceJobPresence.Loaded;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(Directory.Exists(layout.BaseDir));

        s.Files.PresenceOverrides.Clear();
        File.WriteAllText(layout.SystemProxyJournalPath, "{}");
        Assert.IsType<ValidationFailedError>(s.Installer.Uninstall(new()).Error);
        File.Delete(layout.SystemProxyJournalPath);

        File.WriteAllText(layout.StateDir + "/uninstall-unsealed", "corrupt!");
        Assert.IsType<ValidationFailedError>(s.Installer.Uninstall(new()).Error);
        File.WriteAllText(layout.StateDir + "/uninstall-unsealed", "unsealed");

        Success(s.Installer.Uninstall(new()));
        Assert.False(Directory.Exists(layout.BaseDir));
        Assert.False(File.Exists(layout.RootPlistPath));
        Assert.False(File.Exists(layout.DaemonPlistPath));
    });

    [Fact]
    public void FreshInstallRefusesFirmlinkAncestorSourceEvenWhenManagedDirectoryDoesNotExistYet() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var container = Path.GetDirectoryName(s.Layout.RootPrefix)!;
        s.SignedSource(key, "1.0.0", 7, sourceDir: container);
        var manifestBefore = File.ReadAllBytes(container + "/" + BundleManifest.FileName);

        Assert.False(Directory.Exists(s.Layout.BaseDir));
        Assert.False(Directory.Exists(s.Layout.ReleasesDir));

        var sourceVariant = Directory.Exists("/System/Volumes/Data" + container)
            ? "/System/Volumes/Data" + container
            : container;
        Assert.IsType<InvalidValueError>(installer.Install(new(SourcePath: sourceVariant)).Error);
        Assert.False(Directory.Exists(s.Layout.BaseDir));
        Assert.Equal(manifestBefore, File.ReadAllBytes(container + "/" + BundleManifest.FileName));
    });

    [Theory]
    [InlineData("/tmp")]
    [InlineData("/var/tmp")]
    public void LiteralTmpAndVarSandboxRootsSupportUpgradePruningAndOrphanRepair(string aliasBase)
    {
        var sandboxRoot = $"{aliasBase}/switchboard-alias-test-{Guid.NewGuid():N}";
        try
        {
            var s = new Sandbox(sandboxRoot);
            Success(s.Installer.Install(new(Version: "1.0.0")));
            Success(s.Installer.Upgrade(new(Version: "1.1.0")));
            s.PopulateUnjournaledReleaseDir("1.1.5", includeDashboard: true);
            Success(s.Installer.Repair(new()));
            Assert.False(Directory.Exists(s.Release("1.1.5")));
            Success(s.Installer.Upgrade(new(Version: "1.2.0")));
            s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
            Assert.False(Directory.Exists(s.Release("1.0.0")));
        }
        finally
        {
            var physical = "/private" + sandboxRoot;
            if (Directory.Exists(physical))
            {
                Directory.Delete(physical, recursive: true);
            }
        }
    }

    private static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    private static void Success(UnitResult result) =>
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);

    private static void Rehearse(Action<Sandbox> test)
    {
        var directory = Directory.CreateTempSubdirectory("switchboard-installer-");
        try
        {
            var name = directory.FullName;
            if (name.StartsWith("/var/", StringComparison.Ordinal) || name.StartsWith("/tmp/", StringComparison.Ordinal))
            {
                name = "/private" + name;
            }

            test(new Sandbox(name + "/sandbox"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private sealed class Sandbox
    {
        internal Sandbox(string root)
        {
            Layout = new(root);
            Files = new(root);
            Installer = new(Files, Clock);
            Store = new(Files, Layout);
        }

        internal InstallerLayout Layout { get; }
        internal RehearsalSystem Files { get; }
        internal InstallerOrchestrator Installer { get; }
        internal InstallerStateStore Store { get; }
        internal ReleaseState State => Assert.IsType<ReleaseState>(Store.ReadReleaseState());
        internal CaTrustRecord Trust => Assert.IsType<CaTrustRecord>(Store.ReadCaTrustRecord());
        internal string Release(string version) => Layout.ReleasesDir + "/" + version;

        internal void PopulateUnjournaledReleaseDir(
            string version,
            bool includeTempFile = false,
            bool includeDashboard = false)
        {
            var dir = Release(version);
            Directory.CreateDirectory(dir + "/bin");
            Directory.CreateDirectory(dir + "/engine");
            Directory.CreateDirectory(dir + "/launchd");
            File.SetUnixFileMode(dir + "/engine", (UnixFileMode)Modes.PrivateDir);
            File.SetUnixFileMode(dir + "/launchd", (UnixFileMode)Modes.PrivateDir);
            foreach (var name in new[] { "switchboard-root", "switchboard-daemon", "switchboard", "switchboard-installer" })
            {
                var binPath = dir + "/bin/" + name;
                File.WriteAllText(binPath, "staged");
                File.SetUnixFileMode(binPath, (UnixFileMode)Modes.PublicDir);
            }

            var enginePath = dir + "/engine/mihomo";
            File.WriteAllText(enginePath, "staged");
            File.SetUnixFileMode(enginePath, (UnixFileMode)Modes.PublicDir);
            var plistPath = dir + "/launchd/com.switchboard.root.plist";
            File.WriteAllText(plistPath, "<plist/>");
            File.SetUnixFileMode(plistPath, (UnixFileMode)Modes.PrivateFile);
            if (includeDashboard)
            {
                Directory.CreateDirectory(dir + "/dashboard/assets");
                var indexPath = dir + "/dashboard/index.html";
                File.WriteAllText(indexPath, "<!doctype html>");
                File.SetUnixFileMode(indexPath, (UnixFileMode)Modes.PublicFile);
                var appJsPath = dir + "/dashboard/assets/app.js";
                File.WriteAllText(appJsPath, "console.log('ok');");
                File.SetUnixFileMode(appJsPath, (UnixFileMode)Modes.PublicFile);
            }

            if (includeTempFile)
            {
                var tempFile = dir + "/bin/.install-0123456789abcdef0123456789abcdef";
                File.WriteAllText(tempFile, "partial");
                File.SetUnixFileMode(tempFile, (UnixFileMode)Modes.PrivateFile);
            }
        }

        internal string SavedJob(string version, string path) => Release(version) + "/launchd/" + Path.GetFileName(path);

        internal void Install() => Success(Installer.Install(new(Version: "1.0.0")));

        internal InstallerOrchestrator WithTrust(ECDsa key) =>
            new(Files, Clock, PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value);

        internal InstallerOptions SignedSource(ECDsa key, string version, long? sequence,
            bool machO = false, string? sourceDir = null, string? oldestUpgradable = null,
            bool includeDashboard = false, bool includeNestedDashboardAsset = false,
            string? engineVersion = null, string? engineArchiveSha256 = null,
            long? engineBinarySizeBytesOverride = null)
        {
            var source = sourceDir ?? Layout.RootPrefix + "/source";
            Directory.CreateDirectory(source + "/bin");
            Directory.CreateDirectory(source + "/engine");
            var engine = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
                ? MihomoReleaseCatalog.Arm64 : MihomoReleaseCatalog.X64;
            var rid = engine.RuntimeIdentifier;
            var enginePin = Write("engine/mihomo");
            IReadOnlyList<ReleaseAssetRecord>? dashboardAssets = null;
            if (includeDashboard)
            {
                Directory.CreateDirectory(source + "/dashboard");
                var html = Encoding.UTF8.GetBytes("<!doctype html><html><body>SwitchBoard</body></html>");
                var htmlPath = source + "/dashboard/index.html";
                File.WriteAllBytes(htmlPath, html);
                var assets = new List<ReleaseAssetRecord>
                {
                    new("dashboard/index.html", html.Length, Hash(htmlPath)),
                };
                if (includeNestedDashboardAsset)
                {
                    Directory.CreateDirectory(source + "/dashboard/assets");
                    var js = Encoding.UTF8.GetBytes($"console.log('SwitchBoard {version}');");
                    var jsPath = source + "/dashboard/assets/app.js";
                    File.WriteAllBytes(jsPath, js);
                    assets.Add(new("dashboard/assets/app.js", js.Length, Hash(jsPath)));
                }

                dashboardAssets = assets;
            }

            var parsedVersion = ReleaseVersion.Parse(version).Value;
            var artifact = new BundleArtifactRecord(rid,
                Write("bin/switchboard-installer"), Write("bin/switchboard-root"), Write("bin/switchboard-daemon"),
                Write("bin/switchboard"), engineVersion ?? engine.Version, engineArchiveSha256 ?? engine.ArchiveSha256Hex,
                enginePin, engineBinarySizeBytesOverride ?? new FileInfo(source + "/engine/mihomo").Length, DashboardAssets: dashboardAssets);
            var doc = new BundleManifestDocument(2, version, parsedVersion.NaturalChannel, oldestUpgradable ?? "1.0.0",
                Clock.GetUtcNow().AddHours(-1), artifact, ManifestSequence: sequence);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(doc, ReleaseJsonContext.Default.BundleManifestDocument);
            File.WriteAllBytes(source + "/" + BundleManifest.FileName, bytes);
            File.WriteAllBytes(source + "/" + BundleManifest.SignatureFileName, ReleaseSignatureVerifier.SignManifestForTooling(bytes, "active", key).Value);
            return new(SourcePath: source);

            string Write(string name)
            {
                var path = source + "/" + name;
                if (machO)
                {
                    var header = new byte[64];
                    global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0, 4), 0xFEEDFACFu);
                    global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4, 4),
                        rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u);
                    global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12, 4), 2u);
                    Encoding.UTF8.GetBytes(name).AsSpan(0, Math.Min(name.Length, 32)).CopyTo(header.AsSpan(32));
                    File.WriteAllBytes(path, header);
                }
                else
                {
                    File.WriteAllText(path, $"Sandbox {name} {version}");
                }

                return Hash(path);
            }
        }

        internal string SignedZip(ECDsa key, string version, long? sequence, bool wrappedInRootFolder,
            bool includeDashboard, bool includeDocs)
        {
            var stage = Layout.RootPrefix + $"/zip-stage-{version}-{Guid.NewGuid():N}";
            SignedSource(key, version, sequence, sourceDir: stage, includeDashboard: includeDashboard);
            if (includeDocs)
            {
                File.WriteAllText(stage + "/README.md", "# SwitchBoard\n");
                Directory.CreateDirectory(stage + "/documents");
                File.WriteAllText(stage + "/documents/INSTALL.md", "# Install\n");
            }

            var rid = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64";
            var prefix = wrappedInRootFolder ? $"switchboard-{version}-{rid}/" : "";
            var zipPath = Layout.RootPrefix + $"/switchboard-{version}-{rid}-{Guid.NewGuid():N}.zip";
            using var stream = File.Create(zipPath);
            using var archive = new global::System.IO.Compression.ZipArchive(stream, global::System.IO.Compression.ZipArchiveMode.Create);
            foreach (var file in Directory.EnumerateFiles(stage, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
            {
                var rel = Path.GetRelativePath(stage, file).Replace(Path.DirectorySeparatorChar, '/');
                var entry = archive.CreateEntry(prefix + rel);
                using var dest = entry.Open();
                dest.Write(File.ReadAllBytes(file));
            }

            return zipPath;
        }

        internal string PoisonedZip(string baseZip, string kind)
        {
            var copyPath = Layout.RootPrefix + $"/poison-{kind}-{Guid.NewGuid():N}.zip";
            File.Copy(baseZip, copyPath);
            using var stream = File.Open(copyPath, FileMode.Open, FileAccess.ReadWrite);
            using var archive = new global::System.IO.Compression.ZipArchive(stream, global::System.IO.Compression.ZipArchiveMode.Update);
            switch (kind)
            {
                case "traversal":
                    using (var s = archive.CreateEntry("../evil.sh").Open()) s.Write("boom"u8);
                    break;
                case "symlink":
                    var link = archive.CreateEntry("documents/LINK.md");
                    link.ExternalAttributes = (0xA000 | 0x1FF) << 16;
                    using (var s = link.Open()) s.Write("/etc/passwd"u8);
                    break;
                case "unexpected":
                    using (var s = archive.CreateEntry("bin/evil").Open()) s.Write("boom"u8);
                    break;
                case "duplicate":
                    using (var s = archive.CreateEntry("MANIFEST.JSON").Open()) s.Write("{}"u8);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind));
            }

            return copyPath;
        }

        internal void AssertSelection(string version, EngineBinarySource source)
        {
            var current = State.Current;
            Assert.Equal(version, current.Version);
            Assert.Equal(Release(version), Files.ReadLink(Layout.CurrentLinkPath));
            Assert.Equal(Layout.CurrentLinkPath + "/bin/switchboard", Files.ReadLink(Layout.BinSymlinkPath));
            Assert.Equal(Layout.CurrentLinkPath + "/bin/switchboard-installer", Files.ReadLink(Layout.InstallerSymlinkPath));
            Assert.Equal(source, current.Engine.Source);
            Assert.Equal(current.Engine.Validate(), Store.ReadEngineBinaryState());
            var binary = source == EngineBinarySource.Bundled ? "mihomo" : "override-" + current.Engine.PinnedSha256Hex;
            Assert.Equal(current.Engine.PinnedSha256Hex, Hash(Release(version) + "/engine/" + binary));
        }

        internal (string Path, string Pin) OverrideFile()
        {
            var path = Layout.RootPrefix + "/test-engine";
            File.WriteAllText(path, "inert administrator override");
            return (path, Hash(path));
        }

        internal Dictionary<string, byte[]> MarkOriginalJobs()
        {
            var jobs = new Dictionary<string, byte[]>();
            foreach (var path in new[] { Layout.RootPlistPath, Layout.DaemonPlistPath })
            {
                var bytes = Encoding.UTF8.GetBytes(File.ReadAllText(path) + "<!-- previous release -->\n");
                File.WriteAllBytes(path, bytes);
                File.WriteAllBytes(SavedJob(State.Current.Version, path), bytes);
                jobs.Add(path, bytes);
            }

            var existingDigests = Store.ReadLaunchdDigests();
            var updatedCurrent = new LaunchdSlotDigests(
                State.Current.Version,
                Hash(Layout.RootPlistPath),
                Hash(Layout.DaemonPlistPath));
            var updatedPrevious = State.Previous is { } prev ? existingDigests?.Find(prev.Version) : null;
            Store.WriteLaunchdDigests(new(1, updatedCurrent, updatedPrevious));
            return jobs;
        }

        internal string Cli(int expectedCode, params string[] args)
        {
            var entry = typeof(InstallerOrchestrator).Assembly.EntryPoint;
            Assert.NotNull(entry);
            var main = entry.CreateDelegate<Func<string[], int>>();
            using var output = new StringWriter();
            var stdout = Console.Out;
            var stderr = Console.Error;
            try
            {
                Console.SetOut(output);
                Console.SetError(output);
                var code = main(["--sandbox-root", Layout.RootPrefix, .. args]);
                Assert.Equal(expectedCode, code);
                return output.ToString().Trim();
            }
            finally
            {
                Console.SetOut(stdout);
                Console.SetError(stderr);
            }
        }
    }

    private class RehearsalSystem(string root) : SandboxSystem(root)
    {
        internal bool FailNextTlsCheck { get; set; }
        internal bool FailLoadServiceJob { get; set; }
        internal bool FailUnseal { get; set; }
        internal string? FailUnloadAfterBootoutForLabel { get; set; }
        internal bool RejectConfiguration { get; set; }
        internal bool FailNextLegacyJournalDelete { get; set; }
        internal bool CorruptReleaseStateAfterNextCommitWrite { get; set; }
        internal Action<string>? BeforeReadFileAction { get; set; }
        internal Action<string>? BeforePlaceFileAction { get; set; }
        internal Dictionary<string, ServiceJobPresence> PresenceOverrides { get; } = new(StringComparer.Ordinal);
        internal List<string> CheckedReleases { get; } = [];
        private bool _corruptArmed;

        protected override void OnBeforeReadFile(string path) => BeforeReadFileAction?.Invoke(path);

        protected override void OnBeforePlaceFile(string path) => BeforePlaceFileAction?.Invoke(path);

        protected override void OnBeforeDeleteFile(string path)
        {
            if (FailNextLegacyJournalDelete && path.EndsWith("/state/staging-journal.json", StringComparison.Ordinal))
            {
                FailNextLegacyJournalDelete = false;
                throw new IOException("Simulated legacy staging journal unlink failure after commit.");
            }
        }

        protected override void Record(string operation)
        {
            base.Record(operation);
            if (CorruptReleaseStateAfterNextCommitWrite &&
                operation.StartsWith("PlaceFileAtomically ", StringComparison.Ordinal) &&
                operation.EndsWith("/state/release-state.json", StringComparison.Ordinal))
            {
                CorruptReleaseStateAfterNextCommitWrite = false;
                _corruptArmed = true;
                return;
            }

            if (_corruptArmed &&
                operation.StartsWith("DeleteFileNoFollow ", StringComparison.Ordinal) &&
                operation.EndsWith("/state/staging-journal.json", StringComparison.Ordinal))
            {
                _corruptArmed = false;
                File.WriteAllText(new InstallerLayout(RootPrefix).ReleaseStatePath, "{corrupt-json");
            }
        }

        public override void LoadServiceJob(string plistPath)
        {
            base.LoadServiceJob(plistPath);
            if (FailLoadServiceJob)
            {
                throw new IOException("launchctl bootstrap system/com.switchboard.root failed with exit code 5.");
            }
        }

        public override void UnloadServiceJob(string label, string plistPath)
        {
            base.UnloadServiceJob(label, plistPath);
            if (string.Equals(label, FailUnloadAfterBootoutForLabel, StringComparison.Ordinal))
            {
                throw new IOException($"Timed out waiting for launchd to unload system/{label}.");
            }
        }

        public override ServiceJobPresence CheckServiceJobPresence(string label) =>
            PresenceOverrides.TryGetValue(label, out var presence) ? presence : base.CheckServiceJobPresence(label);

        public override void RequestRootLocalUnseal(string localSockPath)
        {
            if (FailUnseal)
            {
                throw new IOException("Root local.sock is unreachable because com.switchboard.root is stopped.");
            }

            base.RequestRootLocalUnseal(localSockPath);
        }

        public override void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash)
        {
            base.CheckDaemonTlsKey(host, port, expectedLeafPublicKeyHash);
            CheckedReleases.Add(ReadLink(new InstallerLayout(RootPrefix).CurrentLinkPath) ?? throw new IOException("Missing release link."));
            if (FailNextTlsCheck)
            {
                FailNextTlsCheck = false;
                throw new TimeoutException();
            }
        }

        public override void VerifyEngineConfigOffline(string enginePath, string configPath, Action? verifyEngineBeforeExecution = null)
        {
            base.VerifyEngineConfigOffline(enginePath, configPath, verifyEngineBeforeExecution);
            if (RejectConfiguration)
            {
                throw new IOException("Simulated incompatible configuration.");
            }
        }
    }

    // Simulates live-host IsSandbox=false trust orchestration while keeping every filesystem and keychain call inside SandboxSystem.
    private sealed class LiveTrustRehearsalSystem(string root) : RehearsalSystem(root), ISystem
    {
        bool ISystem.IsSandbox => false;
    }

    private sealed class FailingTrustRehearsalSystem(string root) : RehearsalSystem(root), ISystem
    {
        bool ISystem.IsSandbox => false;

        void ISystem.InstallScopedSystemTrust(string caPemPath, string caSha256Hex, string policyString) =>
            throw new IOException("Simulated trust-settings failure after keychain mutation.");
    }

    private sealed class FailingRollbackRehearsalSystem(string root) : RehearsalSystem(root), ISystem
    {
        internal bool FailStopJobDuringRollback { get; set; }
        private bool _liveTrustPhase;
        private bool _tlsFailed;
        bool ISystem.IsSandbox => !_liveTrustPhase;

        void ISystem.EnsureServiceAccountAndGroup()
        {
            base.EnsureServiceAccountAndGroup();
            _liveTrustPhase = true;
        }

        public override void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash)
        {
            try
            {
                base.CheckDaemonTlsKey(host, port, expectedLeafPublicKeyHash);
            }
            catch (TimeoutException)
            {
                _tlsFailed = true;
                throw;
            }
        }

        void ISystem.UnloadServiceJob(string label, string plistPath)
        {
            if (_tlsFailed && FailStopJobDuringRollback)
            {
                throw new IOException("Simulated launchctl bootout failure during rollback.");
            }

            base.UnloadServiceJob(label, plistPath);
        }
    }
}
