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
            layout.ReleaseProvenancePath,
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
        var original = s.State.Current;
        var jobs = s.MarkOriginalJobs();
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
        var original = s.State;
        Assert.Equal(7L, original.LastManifestSequence);
        var jobs = s.MarkOriginalJobs();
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedUpgradeRollbackOrphanIsPrunedByRepairAndRetryUpgradeSucceeds(bool failBeforeRegistration) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        // Simulate launchctl bootstrap failing during both cutover and rollback Restore,
        // both when bootstrap fails before registering the job and when partially registered.
        s.Files.FailLoadServiceJob = !failBeforeRegistration;
        s.Files.FailLoadServiceJobBeforeRegistration = failBeforeRegistration;
        var failed = s.Installer.Upgrade(new(Version: "1.2.0"));
        var error = Assert.IsType<UnavailableError>(failed.Error);
        Assert.Contains("BackupAndReconcileServiceJobs", error.Message, StringComparison.Ordinal);
        Assert.Contains("rollback failed", error.Message, StringComparison.Ordinal);
        Assert.True(Directory.Exists(s.Release("1.2.0")));
        Assert.Equal("1.1.0", s.State.Current.Version);
        Assert.Equal("1.0.0", s.State.Previous?.Version);

        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.2.0", journal.Version);
        Assert.Null(journal.QuarantineName);
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(s.Layout.StagingJournalPath));

        // Repair plan announces orphan pruning without mutating the populated installation.
        s.Files.FailLoadServiceJob = false;
        s.Files.FailLoadServiceJobBeforeRegistration = false;
        var beforePlanOps = s.Files.Operations.Count;
        var repairPlan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Equal(beforePlanOps, s.Files.Operations.Count);
        Assert.Contains("PruneOldReleases", repairPlan, StringComparison.Ordinal);
        Assert.Contains("Prune orphaned release 1.2.0 after successful verification.", repairPlan, StringComparison.Ordinal);

        // Repair restricts staging-journal.json to 0600 root:wheel before restoring daemon traversal,
        // then quarantines and removes the recorded orphan and clears the journal.
        File.SetUnixFileMode(s.Layout.StateDir, (UnixFileMode)Modes.PrivateDir);
        File.SetUnixFileMode(s.Layout.StagingJournalPath, (UnixFileMode)Modes.GroupFile);
        var beforeRepairOps = s.Files.Operations.Count;
        Success(s.Installer.Repair(new()));
        var repairOps = s.Files.Operations.Skip(beforeRepairOps).ToList();
        var grant = repairOps.IndexOf("EnsureDirectory 750 root:_switchboard " + s.Layout.StateDir);
        Assert.True(grant >= 0);
        Assert.Contains("EnsurePrivateFile 600 root:wheel " + s.Layout.StagingJournalPath, repairOps.Take(grant));

        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal("1.0.0", s.State.Previous?.Version);
        Assert.True(Directory.Exists(s.Release("1.0.0")));
        Assert.True(Directory.Exists(s.Release("1.1.0")));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        Assert.Null(s.Store.ReadStagingJournal());

        // Retrying the upgrade now succeeds cleanly and prunes 1.0.0.
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void UpgradeAndFreshInstallDirectlyReclaimJournaledOrphanAndResumeInterruptedQuarantine() => Rehearse(s =>
    {
        // Fresh install plans and reclaims a clean journaled partial staging orphan (including .install-* temp files).
        var freshTemp = s.SeedJournaledOrphan("1.0.0", includeTempFile: true);
        var freshPlan = s.Installer.Plan(InstallOperation.Install, new()).Value;
        Assert.Contains("Reclaim or prune orphaned release 1.0.0 if unreferenced.", freshPlan, StringComparison.Ordinal);
        Success(s.Installer.Install(new(Version: "1.0.0")));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(freshTemp!));
        Assert.Null(s.Store.ReadStagingJournal());

        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        // Seed an interrupted staging orphan recorded in staging-journal.json (including a temp file and dashboard).
        var tempFile = s.SeedJournaledOrphan("1.2.0", includeTempFile: true, includeDashboard: true);
        var beforePlanOps = s.Files.Operations.Count;
        var upgradePlan = s.Installer.Plan(InstallOperation.Upgrade, new()).Value;
        Assert.Equal(beforePlanOps, s.Files.Operations.Count);
        Assert.Contains("Prune 1.0.0 after successful verification.", upgradePlan, StringComparison.Ordinal);
        Assert.Contains("Reclaim or prune orphaned release 1.2.0 if unreferenced.", upgradePlan, StringComparison.Ordinal);

        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.False(File.Exists(tempFile!));
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());

        // Simulate a process crash midway through quarantined removal (bin/ already removed, launchd/ and dashboard/ left)
        // using the real quarantine journal persisted before removal began.
        s.SeedJournaledOrphan("1.1.5", includeDashboard: true);
        string? interruptedQuarantine = null;
        s.Files.BeforeQuarantinedRemoval = quarantinedPath =>
        {
            interruptedQuarantine = quarantinedPath;
            Directory.Delete(quarantinedPath + "/bin", recursive: true);
            throw new IOException("Simulated crash midway through quarantined removal.");
        };
        var interrupted = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.2.0 remains committed", interrupted.Message, StringComparison.Ordinal);
        Assert.NotNull(interruptedQuarantine);
        Assert.False(Directory.Exists(interruptedQuarantine + "/bin"));
        Assert.True(File.Exists(interruptedQuarantine + "/dashboard/index.html"));
        var quarantine = Path.GetFileName(interruptedQuarantine);

        s.Files.BeforeQuarantinedRemoval = null;
        var resumePlan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Contains($"Resume cleanup of quarantined release 1.1.5 ({quarantine}).", resumePlan, StringComparison.Ordinal);
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(interruptedQuarantine));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void UnrecordedEntriesAndExtraAdminFilesAreNeverDeletedByRepairOrUpgrade() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        Success(installer.Install(s.SignedSource(key, "1.0.0", 7, includeDashboard: true)));
        Success(installer.Upgrade(s.SignedSource(key, "1.1.0", 8, includeDashboard: true)));

        // Unrecorded entries under releases/ — non-version directories, empty staged dirs with notes,
        // full staged-looking directories, dev-version directories, and version-shaped regular files —
        // are never scanned or deleted by repair or unrelated signed upgrades.
        var nonVersion = s.Layout.ReleasesDir + "/notes";
        Directory.CreateDirectory(nonVersion);
        File.WriteAllText(nonVersion + "/keep.txt", "unrelated");

        var emptyWithNotes = s.Release("1.0.7");
        Directory.CreateDirectory(emptyWithNotes + "/bin");
        Directory.CreateDirectory(emptyWithNotes + "/engine");
        Directory.CreateDirectory(emptyWithNotes + "/launchd");
        Directory.CreateDirectory(emptyWithNotes + "/dashboard");
        File.WriteAllText(emptyWithNotes + "/dashboard/notes.txt", "admin note");

        s.PopulateUnjournaledReleaseDir("1.0.8", includeDashboard: true);

        var devVersion = "1.0.9-alpha.1-dev.20261215T000000Z";
        s.PopulateUnjournaledReleaseDir(devVersion, includeDashboard: true);

        var versionFile = s.Release("1.2.3");
        File.WriteAllText(versionFile, "admin regular file");

        Success(installer.Repair(new()));
        Success(installer.Upgrade(s.SignedSource(key, "1.2.0", 9, includeDashboard: true)));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Equal("unrelated", File.ReadAllText(nonVersion + "/keep.txt"));
        Assert.Equal("admin note", File.ReadAllText(emptyWithNotes + "/dashboard/notes.txt"));
        Assert.True(File.Exists(s.Release("1.0.8") + "/dashboard/index.html"));
        Assert.True(File.Exists(s.Release(devVersion) + "/bin/switchboard"));
        Assert.Equal("admin regular file", File.ReadAllText(versionFile));

        // Occupying the requested target slot with an unjournaled directory or a symlink fails closed intact.
        s.PopulateUnjournaledReleaseDir("1.2.4", includeDashboard: true);
        var unjournaledRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.4")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", unjournaledRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("not recorded", unjournaledRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.2.4") + "/dashboard/index.html"));

        var outside = Directory.CreateDirectory(s.Layout.RootPrefix + "/outside-target");
        File.WriteAllText(outside.FullName + "/sentinel.txt", "do not delete");
        Directory.CreateSymbolicLink(s.Release("1.2.5"), outside.FullName);
        var symlinkRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.5")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", symlinkRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(outside.FullName + "/sentinel.txt"));

        // Even a genuinely journaled orphan with valid dashboard/index.html is refused intact when extra
        // administrator files (such as invalid-grammar names, 0600 private notes, or unmanifested .js files) exist.
        s.SeedJournaledOrphan("1.3.0", includeDashboard: true);
        var orphanDir = s.Release("1.3.0");
        var extraDots = orphanDir + "/dashboard/admin..notes.txt";
        var extraPrivate = orphanDir + "/dashboard/private.txt";
        var extraJs = orphanDir + "/dashboard/assets/extra.js";
        File.WriteAllText(extraDots, "keep dots");
        File.WriteAllText(extraPrivate, "keep private");
        File.SetUnixFileMode(extraPrivate, (UnixFileMode)Modes.PrivateFile);
        File.WriteAllText(extraJs, "console.log('keep');");

        var repairRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("Release 1.2.0 remains committed", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.3.0", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("keep dots", File.ReadAllText(extraDots));
        Assert.Equal("keep private", File.ReadAllText(extraPrivate));
        Assert.Equal("console.log('keep');", File.ReadAllText(extraJs));

        var directReclaimRefusal = Assert.IsType<UnavailableError>(
            installer.Upgrade(s.SignedSource(key, "1.3.0", 10, includeDashboard: true)).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", directReclaimRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("keep dots", File.ReadAllText(extraDots));
        Assert.Equal("keep private", File.ReadAllText(extraPrivate));
        Assert.Equal("console.log('keep');", File.ReadAllText(extraJs));

        // Removing the unmanifested files allows repair to cleanly prune 1.3.0.
        File.Delete(extraDots);
        File.Delete(extraPrivate);
        File.Delete(extraJs);
        Success(installer.Repair(new()));
        Assert.False(Directory.Exists(orphanDir));
        Assert.Null(s.Store.ReadStagingJournal());

        // Adding unmanifested administrator files or modifying a manifest-pinned dashboard file inside retained
        // Previous (1.1.0) causes post-commit pruning to refuse deletion while leaving 1.3.0 active, preserving
        // every file in 1.1.0, and retaining 1.1.0 in staging-journal.json so repair finishes cleanup once resolved.
        var prevExtra = s.Release("1.1.0") + "/dashboard/admin..notes.txt";
        var prevPrivate = s.Release("1.1.0") + "/dashboard/private.txt";
        var prevIndex = s.Release("1.1.0") + "/dashboard/index.html";
        var originalPrevIndex = File.ReadAllBytes(prevIndex);
        File.WriteAllText(prevExtra, "preserve previous dots");
        File.WriteAllText(prevPrivate, "preserve previous private");
        File.SetUnixFileMode(prevPrivate, (UnixFileMode)Modes.PrivateFile);
        File.WriteAllText(prevIndex, "<!-- admin customized dashboard html of normal size -->");

        var pruneRefusal = Assert.IsType<UnavailableError>(
            installer.Upgrade(s.SignedSource(key, "1.3.0", 10, includeDashboard: true)).Error);
        Assert.Contains("Release 1.3.0 remains committed", pruneRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", pruneRefusal.Message, StringComparison.Ordinal);
        s.AssertSelection("1.3.0", EngineBinarySource.Bundled);
        Assert.Equal("preserve previous dots", File.ReadAllText(prevExtra));
        Assert.Equal("preserve previous private", File.ReadAllText(prevPrivate));
        Assert.Equal("<!-- admin customized dashboard html of normal size -->", File.ReadAllText(prevIndex));
        Assert.Equal("1.1.0", s.Store.ReadStagingJournal()?.Version);

        // Removing only the extra files still refuses while index.html does not match its signed digest.
        File.Delete(prevExtra);
        File.Delete(prevPrivate);
        var digestRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("Release 1.3.0 remains committed", digestRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("<!-- admin customized dashboard html of normal size -->", File.ReadAllText(prevIndex));

        // Restoring the original signed index.html allows repair to cleanly prune retired 1.1.0 and clear the journal.
        File.WriteAllBytes(prevIndex, originalPrevIndex);
        Success(installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void ReplacedOrConcurrentlyOccupiedTargetDirectoryIsNeverDeleted() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        // Case A: Failed rollback writes staging-journal.json with the created directory's (device, inode).
        // If that directory is deleted and an administrator independently creates a new releases/1.2.0
        // (new inode) containing permitted pathnames like dashboard/index.html, repair and upgrade must refuse intact.
        s.Files.FailLoadServiceJob = true;
        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.FailLoadServiceJob = false;
        Assert.Equal("1.2.0", s.Store.ReadStagingJournal()?.Version);

        Directory.Delete(s.Release("1.2.0"), recursive: true);
        Directory.CreateDirectory(s.Release("1.2.0") + "/dashboard");
        var adminIndex = s.Release("1.2.0") + "/dashboard/index.html";
        File.WriteAllText(adminIndex, "<!doctype html>admin independent directory");

        var repairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.2.0", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("<!doctype html>admin independent directory", File.ReadAllText(adminIndex));

        var retryRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", retryRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("<!doctype html>admin independent directory", File.ReadAllText(adminIndex));

        // Removing the independent directory lets repair clear the stale journal cleanly.
        Directory.Delete(s.Release("1.2.0"), recursive: true);
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());

        // Case B1 (RENAME_EXCL empty directory): Another actor creates an EMPTY releases/1.3.0 right before
        // publication. Ordinary renameat replaces an empty directory, so RENAME_EXCL must fail with EEXIST
        // and preserve the competing directory's exact original (device, inode).
        DirectoryIdentity? emptyCompetingId = null;
        s.Files.BeforePublishStagedRelease = (releasesDir, _, versionName) =>
        {
            if (versionName == "1.3.0")
            {
                var target = releasesDir + "/" + versionName;
                Directory.CreateDirectory(target);
                emptyCompetingId = s.Files.ReadDirectoryIdentity(target);
            }
        };

        var emptyRaceFailure = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", emptyRaceFailure.Message, StringComparison.Ordinal);
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Empty(Directory.GetDirectories(s.Layout.ReleasesDir, ".staging-*"));
        Assert.NotNull(emptyCompetingId);
        Assert.Equal(emptyCompetingId, s.Files.ReadDirectoryIdentity(s.Release("1.3.0")));
        Directory.Delete(s.Release("1.3.0"));

        // Case B2 (nonempty competing directory): Another actor creates releases/1.3.0 with files right before
        // RENAME_EXCL publication. Rollback cleans up .staging-<id> and leaves releases/1.3.0 intact.
        var concurrentIndex = s.Release("1.3.0") + "/dashboard/index.html";
        s.Files.BeforePublishStagedRelease = (releasesDir, _, versionName) =>
        {
            if (versionName == "1.3.0")
            {
                var target = releasesDir + "/" + versionName;
                Directory.CreateDirectory(target + "/dashboard");
                File.WriteAllText(concurrentIndex, "<!doctype html>concurrently created");
            }
        };

        var raceFailure = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", raceFailure.Message, StringComparison.Ordinal);
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Empty(Directory.GetDirectories(s.Layout.ReleasesDir, ".staging-*"));
        Assert.Equal("<!doctype html>concurrently created", File.ReadAllText(concurrentIndex));

        s.Files.BeforePublishStagedRelease = null;
        Success(s.Installer.Repair(new()));
        Assert.Equal("<!doctype html>concurrently created", File.ReadAllText(concurrentIndex));

        // Case C: Replacing retired Previous (1.0.0) with a brand-new directory containing exact copies
        // of ALL FIVE authentic signed core binaries and plists (different root inode) is refused intact
        // because state/release-provenance.json recorded 1.0.0's original birth (device, inode).
        var backupCopy = s.Layout.RootPrefix + "/copied-1.0.0";
        CopyDirectory(s.Release("1.0.0"), backupCopy);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        CopyDirectory(backupCopy, s.Release("1.0.0"));
        var retiredRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", retiredRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", retiredRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));

        // Case D: Same-size in-place edit to a saved launchd plist on provenance-tracked Previous (1.1.0)
        // is refused before quarantine because release-provenance.json recorded the placed plist SHA-256.
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        var prevRootPlist = s.Release("1.1.0") + "/launchd/com.switchboard.root.plist";
        var originalPlist = File.ReadAllText(prevRootPlist);
        var editedSameSize = new string('P', originalPlist.Length);
        using (var stream = File.Open(prevRootPlist, FileMode.Open, FileAccess.Write))
        {
            stream.Write(Encoding.UTF8.GetBytes(editedSameSize));
        }

        var plistRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.5")).Error);
        Assert.Contains("Release 1.2.5 remains committed", plistRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", plistRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedSameSize, File.ReadAllText(prevRootPlist));
    });

    [Fact]
    public void FailedInitialJournalWriteOrUnjournaledStagingNeverObstructsTargetRetry() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));

        // Inject a failure when writing the initial staging journal right after creating .staging-<id>.
        // Empty .staging-<id> is cleaned up, releases/1.1.0 is never created, and retrying upgrade succeeds.
        s.Files.FailNextStagingJournalWrite = true;
        var failed = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", failed.Message, StringComparison.Ordinal);
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        Assert.Empty(Directory.GetDirectories(s.Layout.ReleasesDir, ".staging-*"));
        Assert.Null(s.Store.ReadStagingJournal());

        // Even if a hard crash left an empty unjournaled .staging-<id> behind, releases/1.1.0 is unobstructed.
        Directory.CreateDirectory(s.Layout.ReleasesDir + "/.staging-0123456789abcdef0123456789abcdef");
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Theory]
    [InlineData("replace-dashboard-dir")]
    [InlineData("replace-file-inode")]
    [InlineData("modify-file-in-place-same-size")]
    [InlineData("modify-plist-in-place-same-size")]
    [InlineData("modify-temp-file-in-place-same-size")]
    [InlineData("add-extra-file")]
    public void ConcurrentMutationDuringQuarantinedRemovalAbortsAndPreservesReplacementAcrossRetries(string mutation) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var seededTemp = s.SeedJournaledOrphan("1.2.0", includeTempFile: true, includeDashboard: true);
        var tempFileName = Path.GetFileName(seededTemp!);

        string? capturedQuarantine = null;
        string? protectedFile = null;
        string? expectedPreservedContent = null;
        s.Files.BeforeQuarantinedRemoval = quarantinedPath =>
        {
            capturedQuarantine = quarantinedPath;
            switch (mutation)
            {
                case "replace-dashboard-dir":
                    Directory.Delete(quarantinedPath + "/dashboard", recursive: true);
                    Directory.CreateDirectory(quarantinedPath + "/dashboard");
                    protectedFile = quarantinedPath + "/dashboard/notes.txt";
                    expectedPreservedContent = "replacement directory content";
                    File.WriteAllText(protectedFile, expectedPreservedContent);
                    break;
                case "replace-file-inode":
                    protectedFile = quarantinedPath + "/dashboard/assets/app.js";
                    expectedPreservedContent = "console.log('replacement-inode');";
                    File.Delete(protectedFile);
                    File.WriteAllText(protectedFile, expectedPreservedContent);
                    break;
                case "modify-file-in-place-same-size":
                    protectedFile = quarantinedPath + "/dashboard/assets/app.js";
                    expectedPreservedContent = OverwriteSameSizeInPlace(protectedFile, 'X');
                    break;
                case "modify-plist-in-place-same-size":
                    protectedFile = quarantinedPath + "/launchd/com.switchboard.root.plist";
                    expectedPreservedContent = OverwriteSameSizeInPlace(protectedFile, 'Q');
                    break;
                case "modify-temp-file-in-place-same-size":
                    protectedFile = quarantinedPath + "/bin/" + tempFileName;
                    expectedPreservedContent = OverwriteSameSizeInPlace(protectedFile, 'T');
                    break;
                case "add-extra-file":
                    protectedFile = quarantinedPath + "/dashboard/added.js";
                    expectedPreservedContent = "added after validation";
                    File.WriteAllText(protectedFile, expectedPreservedContent);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(mutation));
            }
        };

        var failure = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", failure.Message, StringComparison.Ordinal);
        Assert.Contains("1.2.0", failure.Message, StringComparison.Ordinal);
        Assert.NotNull(capturedQuarantine);
        Assert.NotNull(protectedFile);
        Assert.Equal(expectedPreservedContent, File.ReadAllText(protectedFile));
        Assert.False(Directory.Exists(s.Release("1.2.0")));

        // Journal persists the quarantine name AND the originally validated directory/file identities and digests.
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.2.0", journal.Version);
        Assert.Equal(Path.GetFileName(capturedQuarantine), journal.QuarantineName);
        Assert.NotNull(journal.ValidatedDirectories);
        Assert.NotNull(journal.ValidatedFiles);

        // Subsequent repairs AND upgrades must continue refusing while the replacement/modified file remains,
        // never re-accepting the replacement's new inode or modified content.
        s.Files.BeforeQuarantinedRemoval = null;
        var secondRepair = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", secondRepair.Message, StringComparison.Ordinal);
        Assert.Equal(expectedPreservedContent, File.ReadAllText(protectedFile));

        var blockedUpgrade = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", blockedUpgrade.Message, StringComparison.Ordinal);
        Assert.Equal(expectedPreservedContent, File.ReadAllText(protectedFile));

        // Removing the foreign/replaced entry lets recovery finish deleting the originally validated remainder.
        File.Delete(protectedFile);
        if (mutation == "replace-dashboard-dir")
        {
            Directory.Delete(capturedQuarantine + "/dashboard");
        }

        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(capturedQuarantine));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReplacementAfterDescriptorValidationImmediatelyBeforeUnlinkIsRefusedAcrossRetries(bool replaceDirectory) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.SeedJournaledOrphan("1.2.0", includeDashboard: true);

        string? capturedQuarantine = null;
        string? protectedPath = null;
        const string preservedContent = "replaced right after open descriptor validation";
        s.Files.AfterValidateBeforeUnlink = (quarantinedPath, relPath, isDirectory) =>
        {
            if (!replaceDirectory && !isDirectory && relPath == "bin/switchboard-root")
            {
                capturedQuarantine = quarantinedPath;
                protectedPath = quarantinedPath + "/bin/switchboard-root";
                File.Delete(protectedPath);
                File.WriteAllText(protectedPath, preservedContent);
            }
            else if (replaceDirectory && isDirectory && relPath == "dashboard")
            {
                capturedQuarantine = quarantinedPath;
                var dir = quarantinedPath + "/dashboard";
                Directory.Delete(dir, recursive: true);
                Directory.CreateDirectory(dir);
                protectedPath = dir + "/replaced.txt";
                File.WriteAllText(protectedPath, preservedContent);
            }
        };

        var failure = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", failure.Message, StringComparison.Ordinal);
        Assert.NotNull(capturedQuarantine);
        Assert.NotNull(protectedPath);
        Assert.Equal(preservedContent, File.ReadAllText(protectedPath));

        s.Files.AfterValidateBeforeUnlink = null;
        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Equal(preservedContent, File.ReadAllText(protectedPath));
        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Equal(preservedContent, File.ReadAllText(protectedPath));

        File.Delete(protectedPath);
        if (replaceDirectory)
        {
            Directory.Delete(capturedQuarantine + "/dashboard");
        }

        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(capturedQuarantine));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void CrashAfterCommitBeforeJournalPromotionStillPrunesPendingRetiredReleaseOnRepair() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        // Inject a failure inside FinalizePostCommitState right after release-state.json commits.
        // Because PendingRetirement (1.0.0) was already persisted into staging-journal.json before commit,
        // repair plans and prunes retired 1.0.0 cleanly.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var commitWarning = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", commitWarning.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", commitWarning.Message, StringComparison.Ordinal);
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.Equal("1.0.0", s.Store.ReadStagingJournal()?.PendingRetirement?.Version);
        Assert.True(Directory.Exists(s.Release("1.0.0")));

        var plan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Contains("Prune orphaned release 1.0.0 after successful verification.", plan, StringComparison.Ordinal);

        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void RollbackAndUpgradeProvenanceFailurePreservesBirthIdentityAcrossSlotReversal() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        // Part 1 (reversed-slot provenance): Roll back 1.1.0 -> 1.0.0 with an injected provenance-write failure
        // so release-state.json has Current=1.0.0, Previous=1.1.0 while release-provenance.json still has
        // Current=1.1.0, Previous=1.0.0. Replacing 1.1.0 with copies of all authentic files must still be refused.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var rollbackWarning = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", rollbackWarning.Message, StringComparison.Ordinal);
        Assert.Equal("1.0.0", s.State.Current.Version);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Current.Version);

        var copyOf110 = s.Layout.RootPrefix + "/copy-1.1.0";
        CopyDirectory(s.Release("1.1.0"), copyOf110);
        Directory.Delete(s.Release("1.1.0"), recursive: true);
        CopyDirectory(copyOf110, s.Release("1.1.0"));

        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.1.0") + "/bin/switchboard-root"));

        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.True(File.Exists(s.Release("1.1.0") + "/bin/switchboard-root"));
        Directory.Delete(s.Release("1.1.0"), recursive: true);
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2 (R8-N2 + R14-B5: immediate Current replacement before reconciliation): Upgrade 1.2.0 -> 1.3.0
        // with injected provenance-write failure, then IMMEDIATELY replace Current 1.3.0 with copies under a new
        // inode BEFORE reconciliation. Reconciling from PendingProvenance must preserve 1.3.0's original birth
        // inode, so Upgrade, Repair, and Rollback must ALL refuse early without touching the replacement files.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var upgradeWarning = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("Release 1.3.0 remains committed", upgradeWarning.Message, StringComparison.Ordinal);
        Assert.Equal("1.2.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        Assert.Equal("1.3.0", s.Store.ReadStagingJournal()?.PendingProvenance?.Current.Version);

        var copyOf130 = s.Layout.RootPrefix + "/copy-1.3.0";
        CopyDirectory(s.Release("1.3.0"), copyOf130);
        Directory.Delete(s.Release("1.3.0"), recursive: true);
        CopyDirectory(copyOf130, s.Release("1.3.0"));
        var replacedSavedRootBefore = File.ReadAllBytes(s.SavedJob("1.3.0", s.Layout.RootPlistPath));

        var opsBeforeUpgrade = s.Files.Operations.Count;
        var earlyUpgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.4.0")).Error);
        Assert.Contains("Outgoing release directory identity for 1.3.0 does not match", earlyUpgradeRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeUpgrade),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.False(Directory.Exists(s.Release("1.4.0")));
        Assert.Equal(replacedSavedRootBefore, File.ReadAllBytes(s.SavedJob("1.3.0", s.Layout.RootPlistPath)));

        var opsBeforeRepair = s.Files.Operations.Count;
        var earlyRepairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Active release directory identity for 1.3.0 does not match", earlyRepairRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeRepair),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(replacedSavedRootBefore, File.ReadAllBytes(s.SavedJob("1.3.0", s.Layout.RootPlistPath)));

        var opsBeforeRollback = s.Files.Operations.Count;
        var earlyRollbackRefusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("Outgoing release directory identity for 1.3.0 does not match", earlyRollbackRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeRollback),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(replacedSavedRootBefore, File.ReadAllBytes(s.SavedJob("1.3.0", s.Layout.RootPlistPath)));
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LegacyMigrationProvenanceWriteFailurePreservesRetainedReleaseIdentity(bool replaceRetainedBeforeRepair) => Rehearse(s =>
    {
        // Start with a legacy installation lacking state/release-provenance.json.
        Success(s.Installer.Install(new(Version: "1.0.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        Assert.Null(s.Store.ReadReleaseProvenance());

        // Upgrade 1.0.0 -> 1.1.0 and fail the post-commit provenance write.
        // Pre-cutover legacy migration already persisted 1.0.0 into release-provenance.json,
        // and PendingProvenance in staging-journal.json retains BOTH 1.1.0 and 1.0.0 identities.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var firstWarning = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("Release 1.1.0 remains committed", firstWarning.Message, StringComparison.Ordinal);
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.1.0", journal.PendingProvenance?.Current.Version);
        Assert.Equal("1.0.0", journal.PendingProvenance?.Previous?.Version);

        if (!replaceRetainedBeforeRepair)
        {
            // Untouched legacy retained release 1.0.0 must converge cleanly on direct upgrade to 1.2.0.
            Success(s.Installer.Upgrade(new(Version: "1.2.0")));
            s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
            Assert.False(Directory.Exists(s.Release("1.0.0")));
            Assert.Null(s.Store.ReadStagingJournal());
            Assert.Equal("1.2.0", s.Store.ReadReleaseProvenance()?.Current.Version);
            Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);
            return;
        }

        // Replacing 1.0.0 with authentic copies under a new inode BEFORE repair must NOT let repair adopt
        // the replacement's new inode; a subsequent upgrade to 1.2.0 must refuse to delete the replacement.
        var copyOf100 = s.Layout.RootPrefix + "/copy-1.0.0";
        CopyDirectory(s.Release("1.0.0"), copyOf100);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        CopyDirectory(copyOf100, s.Release("1.0.0"));

        Success(s.Installer.Repair(new()));
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", refusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", refusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));
    });

    [Theory]
    [InlineData("interrupt-after-first-plist")]
    [InlineData("silent-edit-during-prepare")]
    [InlineData("edit-before-service-start")]
    public void PlistModificationDuringPreparationOrBeforeActivationIsRefusedAndPreservedAcrossRetries(string scenario) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));

        var expectedRootSha = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(LaunchdJobRenderer.RenderRootDaemonPlist(s.Layout))));
        var savedRootPlist = s.Release("1.2.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";
        string? editedContent = null;

        switch (scenario)
        {
            case "interrupt-after-first-plist":
                s.Files.BeforePlaceFileAction = path =>
                {
                    if (path == s.Release("1.2.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist")
                    {
                        editedContent = OverwriteSameSizeInPlace(savedRootPlist, 'E');
                        throw new IOException("Simulated interruption right after placing first saved plist.");
                    }
                };
                break;
            case "silent-edit-during-prepare":
                // Edit saved root plist during daemon plist placement and let ServiceJobs.Prepare return normally.
                // Authoritative rendered digest verification must refuse before cutover without rewriting the journal.
                s.Files.BeforePlaceFileAction = path =>
                {
                    if (path == s.Release("1.2.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist")
                    {
                        editedContent = OverwriteSameSizeInPlace(savedRootPlist, 'S');
                    }
                };
                break;
            case "edit-before-service-start":
                // Edit saved root plist after Prepare passed, right before ServiceJobs.Start consumes it.
                s.Files.BeforeUnloadServiceJob = label =>
                {
                    if (label == LaunchdJobRenderer.RootLabel && editedContent is null && File.Exists(savedRootPlist))
                    {
                        editedContent = OverwriteSameSizeInPlace(savedRootPlist, 'A');
                    }
                };
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(scenario));
        }

        var failed = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("BackupAndReconcileServiceJobs", failed.Message, StringComparison.Ordinal);
        Assert.Contains("rollback failed", failed.Message, StringComparison.Ordinal);
        Assert.NotNull(editedContent);
        Assert.Equal(editedContent, File.ReadAllText(savedRootPlist));

        // The durable staging journal must still retain the original authoritative rendered digest.
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        var rootEntry = Assert.Single(journal.AllowedFiles, e => e.RelativePath == "launchd/" + LaunchdJobRenderer.RootLabel + ".plist");
        Assert.Equal(expectedRootSha, rootEntry.Sha256Hex);

        // Both repair and direct upgrade retry must refuse to delete the modified saved plist.
        s.Files.BeforePlaceFileAction = null;
        s.Files.BeforeUnloadServiceJob = null;
        var repairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.2.0", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedContent, File.ReadAllText(savedRootPlist));

        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedContent, File.ReadAllText(savedRootPlist));
    });

    [Theory]
    [InlineData(LaunchdJobRenderer.RootLabel)]
    [InlineData(LaunchdJobRenderer.DaemonLabel)]
    public void RepairCompensationRefusesModifiedSavedPlistAndNeverActivatesIt(string modifiedLabel) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var originalLiveRoot = File.ReadAllBytes(s.Layout.RootPlistPath);
        var originalLiveDaemon = File.ReadAllBytes(s.Layout.DaemonPlistPath);
        var savedPlist = s.Release("1.0.0") + "/launchd/" + modifiedLabel + ".plist";
        string? editedContent = null;

        s.Files.BeforeUnloadServiceJob = label =>
        {
            if (label == LaunchdJobRenderer.RootLabel && editedContent is null)
            {
                editedContent = OverwriteSameSizeInPlace(savedPlist, 'R');
            }
        };

        var opsBeforeRepair = s.Files.Operations.Count;
        var failure = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("BackupAndReconcileServiceJobs", failure.Message, StringComparison.Ordinal);
        Assert.Contains("rollback failed", failure.Message, StringComparison.Ordinal);
        Assert.NotNull(editedContent);
        Assert.Equal(editedContent, File.ReadAllText(savedPlist));

        // Neither activation nor compensation may place the modified bytes into /Library/LaunchDaemons or call LoadServiceJob.
        Assert.Equal(originalLiveRoot, File.ReadAllBytes(s.Layout.RootPlistPath));
        Assert.Equal(originalLiveDaemon, File.ReadAllBytes(s.Layout.DaemonPlistPath));
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeRepair),
            op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
    });

    [Fact]
    public void UpgradeRefusesOutgoingSavedPlistEditedDuringPreparationAndPreservesAuthoritativeProvenance() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var original110RootSha = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance()).Current.RootPlistSha256Hex;
        var outgoingSavedRootPlist = s.Release("1.1.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";

        // Part 1: Modifying the outgoing 1.1.0 saved root plist while placing 1.2.0's daemon plist
        // must fail BEFORE cutover, preserve the edit, and never promote the edited digest into provenance.
        string? editedDuringPrepare = null;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Release("1.2.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist")
            {
                editedDuringPrepare = OverwriteSameSizeInPlace(outgoingSavedRootPlist, 'O');
            }
        };

        var prepareFailure = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("BackupAndReconcileServiceJobs", prepareFailure.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("rollback failed", prepareFailure.Message, StringComparison.Ordinal);
        Assert.NotNull(editedDuringPrepare);
        Assert.Equal(editedDuringPrepare, File.ReadAllText(outgoingSavedRootPlist));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(original110RootSha, s.Store.ReadReleaseProvenance()?.Current.RootPlistSha256Hex);

        // Part 1b (R20-B1): Modifying the outgoing 1.1.0 saved daemon plist while placing 1.2.0's root plist
        // MUST NOT be overwritten by a stale Pass 1 snapshot; upgrade must refuse before cutover, preserve
        // the edited daemon bytes, keep provenance and selection unchanged, and invoke zero unload/load calls.
        s.Files.BeforePlaceFileAction = null;
        Success(s.Installer.Repair(new()));
        var original110Prov = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var outgoingSavedDaemonPlist = s.Release("1.1.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist";
        string? editedDaemonDuringPrepare = null;
        var opsBeforeDaemonEdit = s.Files.Operations.Count;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Release("1.2.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist" &&
                editedDaemonDuringPrepare is null)
            {
                editedDaemonDuringPrepare = OverwriteSameSizeInPlace(outgoingSavedDaemonPlist, 'D');
            }
        };

        var daemonEditFailure = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        Assert.Contains("BackupAndReconcileServiceJobs", daemonEditFailure.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("rollback failed", daemonEditFailure.Message, StringComparison.Ordinal);
        Assert.NotNull(editedDaemonDuringPrepare);
        Assert.Equal(editedDaemonDuringPrepare, File.ReadAllText(outgoingSavedDaemonPlist));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal(original110Prov, s.Store.ReadReleaseProvenance());
        var opsAfterDaemonEdit = s.Files.Operations.Skip(opsBeforeDaemonEdit).ToList();
        Assert.DoesNotContain(opsAfterDaemonEdit, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(opsAfterDaemonEdit, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));

        // Part 2: Repair 1.1.0 back to clean plists, then modify outgoing 1.1.0 saved root plist AFTER Prepare
        // during Stop while upgrading to 1.2.0. The committed Previous provenance for 1.1.0 must retain the
        // pre-edit digest captured during Prepare, so both Rollback and retirement refuse the edited file.
        s.Files.BeforePlaceFileAction = null;
        Success(s.Installer.Repair(new()));
        original110RootSha = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance()).Current.RootPlistSha256Hex;

        string? editedAfterPrepare = null;
        s.Files.BeforeUnloadServiceJob = label =>
        {
            if (label == LaunchdJobRenderer.RootLabel && editedAfterPrepare is null)
            {
                editedAfterPrepare = OverwriteSameSizeInPlace(outgoingSavedRootPlist, 'P');
            }
        };

        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        Assert.NotNull(editedAfterPrepare);
        Assert.Equal(editedAfterPrepare, File.ReadAllText(outgoingSavedRootPlist));
        var provenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.1.0", provenance.Previous?.Version);
        Assert.Equal(original110RootSha, provenance.Previous?.RootPlistSha256Hex);

        s.Files.BeforeUnloadServiceJob = null;
        var rollbackRefusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("RestoreSavedServiceJobsAndPreviousRelease", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedAfterPrepare, File.ReadAllText(outgoingSavedRootPlist));

        var retireRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("Release 1.3.0 remains committed", retireRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", retireRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedAfterPrepare, File.ReadAllText(outgoingSavedRootPlist));
    });

    [Fact]
    public void LegacyRollbackProvenanceWriteFailurePreservesBothReleaseIdentities() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        Assert.Null(s.Store.ReadReleaseProvenance());

        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var warning = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", warning.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit release provenance update failed", warning.Message, StringComparison.Ordinal);
        Assert.Equal("1.0.0", s.State.Current.Version);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.0.0", journal.PendingProvenance?.Current.Version);
        Assert.Equal("1.1.0", journal.PendingProvenance?.Previous?.Version);

        // Replacing 1.1.0 with authentic copies under a new inode BEFORE reconciliation must still be refused on upgrade.
        var copyOf110 = s.Layout.RootPrefix + "/copy-1.1.0";
        CopyDirectory(s.Release("1.1.0"), copyOf110);
        Directory.Delete(s.Release("1.1.0"), recursive: true);
        CopyDirectory(copyOf110, s.Release("1.1.0"));

        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.1.0") + "/bin/switchboard-root"));
    });

    [Fact]
    public void LegacyRepairProvenanceWriteFailurePreservesBothIdentitiesAndExistingOrphanJournal() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        s.SeedJournaledOrphan("1.1.5", includeDashboard: true);

        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var warning = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.1.0 remains committed", warning.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit release provenance update failed", warning.Message, StringComparison.Ordinal);
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.1.5", journal.Version);
        Assert.Equal("1.1.0", journal.PendingProvenance?.Current.Version);
        Assert.Equal("1.0.0", journal.PendingProvenance?.Previous?.Version);

        // Replace 1.0.0 under a new inode before repair reconciles; repair must preserve 1.0.0's original inode
        // from PendingProvenance AND still prune the existing journaled orphan 1.1.5.
        var copyOf100 = s.Layout.RootPrefix + "/copy-1.0.0";
        CopyDirectory(s.Release("1.0.0"), copyOf100);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        CopyDirectory(copyOf100, s.Release("1.0.0"));

        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.1.5")));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);

        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));
    });

    [Fact]
    public void LegacyMissingPreviousDirectoryIsRecordedAbsentAndNeverGrantsAuthorityOverLaterOccupant() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var backupOf100 = s.Layout.RootPrefix + "/backup-1.0.0";
        CopyDirectory(s.Release("1.0.0"), backupOf100);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        Directory.Delete(s.Release("1.0.0"), recursive: true);

        Success(s.Installer.Repair(new()));
        var provenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.1.0", provenance.Current.Version);
        Assert.Null(provenance.Previous);
        Assert.Equal("1.0.0", provenance.AbsentPreviousVersion);
        Assert.Null(s.Store.ReadStagingJournal());

        // Plant a new directory at releases/1.0.0 (even containing authentic 1.0.0 payloads plus admin data).
        CopyDirectory(backupOf100, s.Release("1.0.0"));
        var adminNote = s.Release("1.0.0") + "/admin-note.txt";
        File.WriteAllText(adminNote, "created independently after legacy slot went missing");

        // Rollback must refuse before cutover rather than trusting the unrecorded occupant.
        var rollbackRefusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("no recorded installer provenance", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("rollback failed", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.Equal("created independently after legacy slot went missing", File.ReadAllText(adminNote));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Repair must keep AbsentPreviousVersion and leave the planted directory untouched.
        Success(s.Installer.Repair(new()));
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.AbsentPreviousVersion);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Previous);
        Assert.Equal("created independently after legacy slot went missing", File.ReadAllText(adminNote));

        // Upgrading to 1.2.0 must converge cleanly and never delete the planted releases/1.0.0 directory.
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.Equal("created independently after legacy slot went missing", File.ReadAllText(adminNote));
        var afterUpgrade = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.2.0", afterUpgrade.Current.Version);
        Assert.Equal("1.1.0", afterUpgrade.Previous?.Version);
        Assert.Null(afterUpgrade.AbsentPreviousVersion);
    });

    [Theory]
    [InlineData("failed-compensation-repair")]
    [InlineData("failed-compensation-intervening-upgrade")]
    [InlineData("successful-compensation")]
    public void InterruptedLegacyUpgradeBeforeCommitPreservesPreviousIdentityAcrossCompensationAndRetries(
        string scenario) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        Assert.Null(s.Store.ReadReleaseProvenance());

        var failCompensation = scenario != "successful-compensation";
        var injected = false;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath && !injected)
            {
                injected = true;
                if (failCompensation)
                {
                    s.Files.FailLoadServiceJob = true;
                }

                throw new IOException("Simulated crash immediately before release-state.json commit.");
            }
        };

        var failed = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        if (failCompensation)
        {
            Assert.Contains("rollback failed", failed.Message, StringComparison.Ordinal);
            var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
            Assert.Equal("1.2.0", journal.Version);
            Assert.Equal("1.0.0", journal.PendingRetirement?.Version);
            Assert.NotNull(Assert.Single(journal.PendingRetirement!.AllowedFiles,
                e => e.RelativePath == "launchd/" + LaunchdJobRenderer.RootLabel + ".plist").Sha256Hex);
            Assert.NotNull(Assert.Single(journal.PendingRetirement.AllowedFiles,
                e => e.RelativePath == "launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist").Sha256Hex);
        }
        else
        {
            // Even when compensation succeeds and clears staging-journal.json + 1.2.0,
            // pre-cutover migration already preserved 1.1.0 and 1.0.0 in release-provenance.json.
            Assert.DoesNotContain("rollback failed", failed.Message, StringComparison.Ordinal);
            Assert.False(Directory.Exists(s.Release("1.2.0")));
            Assert.Null(s.Store.ReadStagingJournal());
        }

        Assert.Equal("1.1.0", s.State.Current.Version);
        Assert.Equal("1.0.0", s.State.Previous?.Version);
        var migrated = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.1.0", migrated.Current.Version);
        Assert.Equal("1.0.0", migrated.Previous?.Version);

        // Replace releases/1.0.0 with authentic copies under a new inode BEFORE any subsequent operation.
        var copyOf100 = s.Layout.RootPrefix + "/copy-1.0.0";
        CopyDirectory(s.Release("1.0.0"), copyOf100);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        CopyDirectory(copyOf100, s.Release("1.0.0"));

        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;

        if (scenario == "failed-compensation-intervening-upgrade")
        {
            var blocker = s.Release("1.3.0") + "/blocker.txt";
            Directory.CreateDirectory(s.Release("1.3.0"));
            File.WriteAllText(blocker, "unrecorded occupant");

            var blocked = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
            Assert.Contains("StageReleaseAndVerifyEngineBinary", blocked.Message, StringComparison.Ordinal);
            Assert.False(Directory.Exists(s.Release("1.2.0")));
            Assert.Null(s.Store.ReadStagingJournal());
            Assert.Equal("unrecorded occupant", File.ReadAllText(blocker));
            Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);

            Directory.Delete(s.Release("1.3.0"), recursive: true);
        }

        if (scenario != "successful-compensation")
        {
            Success(s.Installer.Repair(new()));
            Assert.False(Directory.Exists(s.Release("1.2.0")));
            Assert.Null(s.Store.ReadStagingJournal());
            Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);
        }

        // Subsequent upgrade to 1.3.0 must commit 1.3.0 and refuse to delete the replacement releases/1.0.0.
        var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("Release 1.3.0 remains committed", refusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", refusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedReleaseStateReadbackAndFailedCompensationPreservePendingProvenance(bool withExistingOrphanJournal) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        if (withExistingOrphanJournal)
        {
            s.SeedJournaledOrphan("1.1.5", includeDashboard: true);
        }

        // Allow PlaceFileAtomically to replace release-state.json with Current=1.0.0, Previous=1.1.0,
        // then fail its readback AND fail compensation before Restore can rewrite release-state.json.
        s.Files.FailNextReleaseStateReadbackAndCompensation = true;
        var failed = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("rollback failed", failed.Message, StringComparison.Ordinal);

        // release-state.json on disk already moved to 1.0.0 / 1.1.0 while release-provenance.json still has pre-rollback
        // 1.1.0 / 1.0.0; PendingProvenance MUST remain intact in staging-journal.json (alongside any existing orphan).
        Assert.Equal("1.0.0", s.State.Current.Version);
        Assert.Equal("1.1.0", s.State.Previous?.Version);
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal(withExistingOrphanJournal ? "1.1.5" : "1.0.0", journal.Version);
        Assert.Equal("1.0.0", journal.PendingProvenance?.Current.Version);
        Assert.Equal("1.1.0", journal.PendingProvenance?.Previous?.Version);

        // Replace releases/1.1.0 under a new inode before repair reconciles PendingProvenance.
        var copyOf110 = s.Layout.RootPrefix + "/copy-1.1.0";
        CopyDirectory(s.Release("1.1.0"), copyOf110);
        Directory.Delete(s.Release("1.1.0"), recursive: true);
        CopyDirectory(copyOf110, s.Release("1.1.0"));

        s.Files.FailLoadServiceJob = false;
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        if (withExistingOrphanJournal)
        {
            Assert.False(Directory.Exists(s.Release("1.1.5")));
        }

        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.Previous?.Version);

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", refusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", refusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(s.Release("1.1.0") + "/bin/switchboard-root"));
    });

    [Theory]
    [InlineData("set-binary", LaunchdJobRenderer.RootLabel, true)]
    [InlineData("set-binary", LaunchdJobRenderer.RootLabel, false)]
    [InlineData("set-binary", LaunchdJobRenderer.DaemonLabel, true)]
    [InlineData("set-binary", LaunchdJobRenderer.DaemonLabel, false)]
    [InlineData("reset-binary", LaunchdJobRenderer.RootLabel, true)]
    [InlineData("reset-binary", LaunchdJobRenderer.RootLabel, false)]
    [InlineData("reset-binary", LaunchdJobRenderer.DaemonLabel, true)]
    [InlineData("reset-binary", LaunchdJobRenderer.DaemonLabel, false)]
    public void EngineChangePreflightsSavedPlistsBeforeStoppingRunningServices(
        string operation,
        string label,
        bool deleteSavedPlist) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var (overridePath, overridePin) = s.OverrideFile();
        if (operation == "reset-binary")
        {
            Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        }

        var originalEngine = s.State.Current.Engine;
        var originalLiveRoot = File.ReadAllBytes(s.Layout.RootPlistPath);
        var originalLiveDaemon = File.ReadAllBytes(s.Layout.DaemonPlistPath);
        var savedPlist = s.Release("1.0.0") + "/launchd/" + label + ".plist";
        if (deleteSavedPlist)
        {
            File.Delete(savedPlist);
        }
        else
        {
            OverwriteSameSizeInPlace(savedPlist, 'M');
        }

        var opsBefore = s.Files.Operations.Count;
        var result = operation == "set-binary"
            ? s.Installer.EngineSetBinary(overridePath, overridePin)
            : s.Installer.EngineResetBinary();
        Assert.IsType<UnavailableError>(result.Error);

        // Preflight must fail before stopping or loading any service and before touching engine selection.
        var ops = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(originalEngine, s.State.Current.Engine);
        Assert.Equal(originalEngine.Validate(), s.Store.ReadEngineBinaryState());
        Assert.Equal(originalLiveRoot, File.ReadAllBytes(s.Layout.RootPlistPath));
        Assert.Equal(originalLiveDaemon, File.ReadAllBytes(s.Layout.DaemonPlistPath));
        if (operation == "set-binary")
        {
            Assert.False(File.Exists(s.Release("1.0.0") + "/engine/override-" + overridePin));
        }
    });

    [Theory]
    [InlineData(LaunchdJobRenderer.RootLabel)]
    [InlineData(LaunchdJobRenderer.DaemonLabel)]
    public void DirectRollbackAfterInterruptedLegacyUpgradeRefusesModifiedSavedPlistBeforeStoppingServices(string modifiedLabel) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);

        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated crash immediately before release-state.json commit.");
            }
        };

        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;

        var originalJournal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        var expectedDigest = Assert.Single(originalJournal.PendingRetirement!.AllowedFiles,
            e => e.RelativePath == "launchd/" + modifiedLabel + ".plist").Sha256Hex;

        // Modify the saved plist in 1.0.0 AFTER PendingRetirement recorded its original digest.
        var savedPlist = s.Release("1.0.0") + "/launchd/" + modifiedLabel + ".plist";
        var editedContent = OverwriteSameSizeInPlace(savedPlist, 'B');
        var originalLiveRoot = File.ReadAllBytes(s.Layout.RootPlistPath);
        var originalLiveDaemon = File.ReadAllBytes(s.Layout.DaemonPlistPath);
        var opsBeforeRollback = s.Files.Operations.Count;

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("RestoreSavedServiceJobsAndPreviousRelease", refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("rollback failed", refusal.Message, StringComparison.Ordinal);

        // Must fail BEFORE stopping or loading either service, placing live plists, or promoting the edited digest.
        var ops = s.Files.Operations.Skip(opsBeforeRollback).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(originalLiveRoot, File.ReadAllBytes(s.Layout.RootPlistPath));
        Assert.Equal(originalLiveDaemon, File.ReadAllBytes(s.Layout.DaemonPlistPath));
        Assert.Equal(editedContent, File.ReadAllText(savedPlist));
        var provenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var recordedDigest = modifiedLabel == LaunchdJobRenderer.RootLabel
            ? provenance.Previous?.RootPlistSha256Hex
            : provenance.Previous?.DaemonPlistSha256Hex;
        Assert.Equal(expectedDigest, recordedDigest);
    });

    [Fact]
    public void MatchingLiveAndSavedPlistDriftOnTrackedReleaseIsRefusedBeforeShutdownUntilRepaired() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var originalProvenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());

        // Modify BOTH live and saved root plist for tracked release 1.1.0 to identical unauthorized bytes.
        var driftedBytes = Encoding.UTF8.GetBytes(File.ReadAllText(s.Layout.RootPlistPath) + "<!-- unauthorized drift -->\n");
        File.WriteAllBytes(s.Layout.RootPlistPath, driftedBytes);
        File.WriteAllBytes(s.SavedJob("1.1.0", s.Layout.RootPlistPath), driftedBytes);

        foreach (var attempt in new Func<UnitResult>[]
        {
            () => s.Installer.Upgrade(new(Version: "1.2.0")),
            () => s.Installer.Rollback(new()),
        })
        {
            var opsBefore = s.Files.Operations.Count;
            var refusal = Assert.IsType<UnavailableError>(attempt().Error);
            Assert.Contains("does not match the recorded release provenance", refusal.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("rollback failed", refusal.Message, StringComparison.Ordinal);
            var ops = s.Files.Operations.Skip(opsBefore).ToList();
            Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
            Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
            Assert.Equal(originalProvenance, s.Store.ReadReleaseProvenance());
            s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        }

        // Explicit repair regenerates both plists from the renderer and restores normal upgrades.
        Success(s.Installer.Repair(new()));
        Assert.NotEqual(driftedBytes, File.ReadAllBytes(s.Layout.RootPlistPath));
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void MissingLegacyPlistIsOmittedFromRetirementAllowlistAndRefusesLaterOccupant() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);

        var missingDaemonPlist = s.Release("1.0.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist";
        File.Delete(missingDaemonPlist);

        // Commit 1.2.0 while injecting a post-commit provenance-write failure so retirement of 1.0.0 stays pending.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var warning = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", warning.Message, StringComparison.Ordinal);
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        var pending = Assert.IsType<RetiredReleaseRecord>(journal.PendingRetirement);
        Assert.Equal("1.0.0", pending.Version);
        Assert.Contains(pending.AllowedFiles, e => e.RelativePath == "launchd/" + LaunchdJobRenderer.RootLabel + ".plist");
        Assert.DoesNotContain(pending.AllowedFiles, e => e.RelativePath == "launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist");

        // An administrator places a new file at the formerly absent daemon plist path before repair resumes cleanup.
        const string adminBytes = "administrator file placed at formerly absent plist path";
        File.WriteAllText(missingDaemonPlist, adminBytes);
        File.SetUnixFileMode(missingDaemonPlist, (UnixFileMode)Modes.PrivateFile);

        var firstRepairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.2.0 remains committed", firstRepairRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", firstRepairRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(adminBytes, File.ReadAllText(missingDaemonPlist));
        Assert.Equal("1.0.0", s.Store.ReadStagingJournal()?.Version);

        // Retrying repair keeps refusing and preserves the administrator file.
        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Equal(adminBytes, File.ReadAllText(missingDaemonPlist));

        // Removing the conflicting file allows repair to finish retiring 1.0.0 cleanly.
        File.Delete(missingDaemonPlist);
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void ConflictingProvenanceAndPendingJournalIdentitiesFailClosedWithoutOverwritingProvenance() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var originalProvenanceBytes = File.ReadAllBytes(s.Layout.ReleaseProvenancePath);
        var provenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var conflictingPending = provenance with
        {
            Previous = provenance.Previous! with { RootInode = provenance.Previous.RootInode + 9999 },
        };
        s.Store.WriteStagingJournal(new(
            1,
            "1.1.0",
            provenance.Current.RootDevice,
            provenance.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(
                s.State.Current,
                provenance.Current.RootPlistSha256Hex,
                provenance.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow(),
            PendingProvenance: conflictingPending));

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Conflicting recorded directory identities", refusal.Message, StringComparison.Ordinal);
        Assert.Equal(originalProvenanceBytes, File.ReadAllBytes(s.Layout.ReleaseProvenancePath));
    });

    [Theory]
    [InlineData("direct-rollback")]
    [InlineData("repair-then-upgrade")]
    public void InterruptedLegacyUpgradeWithAbsentPreviousPreservesAbsenceAgainstLaterOccupant(string followUp) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var backupOf100 = s.Layout.RootPrefix + "/backup-1.0.0";
        CopyDirectory(s.Release("1.0.0"), backupOf100);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        Directory.Delete(s.Release("1.0.0"), recursive: true);

        // Interrupt Upgrade 1.2.0 right before release-state.json commit and fail compensation.
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated crash immediately before release-state.json commit.");
            }
        };

        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;

        // Absence of 1.0.0 must already be durably persisted in release-provenance.json.
        var migrated = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.1.0", migrated.Current.Version);
        Assert.Null(migrated.Previous);
        Assert.Equal("1.0.0", migrated.AbsentPreviousVersion);

        // Plant an authentic copy of 1.0.0 before recovery.
        CopyDirectory(backupOf100, s.Release("1.0.0"));
        var marker = s.Release("1.0.0") + "/planted-marker.txt";
        File.WriteAllText(marker, "planted after absence");

        if (followUp == "direct-rollback")
        {
            var opsBefore = s.Files.Operations.Count;
            var refusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
            Assert.Contains("no recorded installer provenance", refusal.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("rollback failed", refusal.Message, StringComparison.Ordinal);
            var ops = s.Files.Operations.Skip(opsBefore).ToList();
            Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
            Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
            Assert.Equal("planted after absence", File.ReadAllText(marker));
            return;
        }

        // Repair must clean up 1.2.0, preserve AbsentPreviousVersion, and leave planted 1.0.0 untouched.
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.AbsentPreviousVersion);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Previous);
        Assert.Equal("planted after absence", File.ReadAllText(marker));

        // Subsequent upgrade must converge cleanly without deleting planted 1.0.0.
        Success(s.Installer.Upgrade(new(Version: "1.3.0")));
        s.AssertSelection("1.3.0", EngineBinarySource.Bundled);
        Assert.Equal("planted after absence", File.ReadAllText(marker));
    });

    [Theory]
    [InlineData(LaunchdJobRenderer.RootLabel)]
    [InlineData(LaunchdJobRenderer.DaemonLabel)]
    public void InterruptedLegacyUpgradeWithMissingPreviousPlistConvergesOnRepairAndUpgradeWithoutAdoptingLaterFile(
        string missingLabel) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);

        var missingPlistPath = s.Release("1.0.0") + "/launchd/" + missingLabel + ".plist";
        File.Delete(missingPlistPath);

        // Interrupt Upgrade 1.2.0 right before release-state.json commit and fail compensation.
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated crash immediately before release-state.json commit.");
            }
        };

        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;

        // Provenance explicitly captures the missing plist as null and keeps the present plist's digest.
        var migrated = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal("1.0.0", migrated.Previous?.Version);
        if (missingLabel == LaunchdJobRenderer.RootLabel)
        {
            Assert.Null(migrated.Previous?.RootPlistSha256Hex);
            Assert.NotNull(migrated.Previous?.DaemonPlistSha256Hex);
        }
        else
        {
            Assert.NotNull(migrated.Previous?.RootPlistSha256Hex);
            Assert.Null(migrated.Previous?.DaemonPlistSha256Hex);
        }

        // Plant a new file at the missing plist path.
        const string planted = "planted file at missing legacy plist path";
        File.WriteAllText(missingPlistPath, planted);
        File.SetUnixFileMode(missingPlistPath, (UnixFileMode)Modes.PrivateFile);

        // Direct rollback must refuse before stopping services because 1.0.0's plist digests are incomplete.
        var opsBeforeRollback = s.Files.Operations.Count;
        var rollbackRefusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("incomplete", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeRollback),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(planted, File.ReadAllText(missingPlistPath));

        // Repair must converge cleanly (never deadlocking!), clean up 1.2.0, preserve null for the missing
        // plist in provenance, and leave the planted file intact.
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Equal(planted, File.ReadAllText(missingPlistPath));
        var afterRepair = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Null(missingLabel == LaunchdJobRenderer.RootLabel
            ? afterRepair.Previous?.RootPlistSha256Hex
            : afterRepair.Previous?.DaemonPlistSha256Hex);

        // Upgrading to 1.3.0 must commit 1.3.0 and refuse to delete 1.0.0 while the planted file remains.
        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("Release 1.3.0 remains committed", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(planted, File.ReadAllText(missingPlistPath));

        // Removing the planted file allows repair to finish retiring 1.0.0 cleanly.
        File.Delete(missingPlistPath);
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Theory]
    [InlineData("set-binary", LaunchdJobRenderer.RootLabel)]
    [InlineData("set-binary", LaunchdJobRenderer.DaemonLabel)]
    [InlineData("reset-binary", LaunchdJobRenderer.RootLabel)]
    [InlineData("reset-binary", LaunchdJobRenderer.DaemonLabel)]
    public void EngineChangeEnforcesJournalOnlyCurrentPlistDigestsBeforeStoppingServices(
        string operation,
        string driftedLabel) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var (overridePath, overridePin) = s.OverrideFile();
        if (operation == "reset-binary")
        {
            Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        }

        // Construct a state where release-provenance.json is absent, staging-journal.json holds Current 1.1.0's
        // authoritative digests (in PendingProvenance.Previous) alongside an incomplete Previous 1.0.0 retirement.
        var originalProvenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var fake120Slot = originalProvenance.Current with { Version = "1.2.0", RootInode = originalProvenance.Current.RootInode + 1234 };
        var journalOnlyPending = new ReleaseProvenance(1, fake120Slot, originalProvenance.Current);
        var incomplete100Retirement = new RetiredReleaseRecord(
            "1.0.0",
            originalProvenance.Previous!.RootDevice,
            originalProvenance.Previous.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(s.State.Previous!, originalProvenance.Previous.RootPlistSha256Hex, daemonPlistSha256Hex: null),
            RequireSignedCorePayload: true);
        s.Store.WriteStagingJournal(new(
            1,
            "1.2.0",
            fake120Slot.RootDevice,
            fake120Slot.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(
                s.State.Current,
                originalProvenance.Current.RootPlistSha256Hex,
                originalProvenance.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow(),
            PendingRetirement: incomplete100Retirement,
            PendingProvenance: journalOnlyPending));
        File.Delete(s.Layout.ReleaseProvenancePath);

        // Drift BOTH live and saved plists to identical unauthorized bytes.
        var livePath = driftedLabel == LaunchdJobRenderer.RootLabel ? s.Layout.RootPlistPath : s.Layout.DaemonPlistPath;
        var driftedBytes = Encoding.UTF8.GetBytes(File.ReadAllText(livePath) + "<!-- drifted -->\n");
        File.WriteAllBytes(livePath, driftedBytes);
        File.WriteAllBytes(s.SavedJob("1.1.0", livePath), driftedBytes);

        var originalEngine = s.State.Current.Engine;
        var opsBefore = s.Files.Operations.Count;
        var result = operation == "set-binary"
            ? s.Installer.EngineSetBinary(overridePath, overridePin)
            : s.Installer.EngineResetBinary();
        Assert.IsType<UnavailableError>(result.Error);

        var ops = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(originalEngine, s.State.Current.Engine);
        Assert.Equal(originalEngine.Validate(), s.Store.ReadEngineBinaryState());
        if (operation == "set-binary")
        {
            Assert.False(File.Exists(s.Release("1.1.0") + "/engine/override-" + overridePin));
        }

        // Materialized provenance must retain the ORIGINAL authoritative digest from the journal, never the drifted bytes.
        var materialized = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal(originalProvenance.Current.RootPlistSha256Hex, materialized.Current.RootPlistSha256Hex);
        Assert.Equal(originalProvenance.Current.DaemonPlistSha256Hex, materialized.Current.DaemonPlistSha256Hex);
        Assert.Null(materialized.Previous?.DaemonPlistSha256Hex);
    });

    [Fact]
    public void RepairTransitionSupersedesDigestOnlyWhenExplicitlyMarkedAndQuarantineValidatesAgainstAllowlist() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        s.MarkOriginalJobs();
        var oldProvenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());

        // Repair changes rendered plists from MarkOriginalJobs (H1) to freshly rendered (H2) and fails post-commit provenance write.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var repairWarning = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", repairWarning.Message, StringComparison.Ordinal);
        var repairJournal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.0.0", repairJournal.RegeneratedPlistsForVersion);
        Assert.NotEqual(oldProvenance.Current.RootPlistSha256Hex, repairJournal.PendingProvenance?.Current.RootPlistSha256Hex);

        // If RegeneratedPlistsForVersion is cleared (non-regeneration transition), conflicting Current digests MUST fail closed.
        var provenanceBeforeTamper = File.ReadAllBytes(s.Layout.ReleaseProvenancePath);
        s.Store.WriteStagingJournal(repairJournal with { RegeneratedPlistsForVersion = null });
        var conflict = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("Conflicting recorded root launchd plist digests", conflict.Message, StringComparison.Ordinal);
        Assert.Equal(provenanceBeforeTamper, File.ReadAllBytes(s.Layout.ReleaseProvenancePath));

        // Restoring RegeneratedPlistsForVersion="1.0.0" allows the committed repair provenance to promote cleanly and upgrade to succeed.
        s.Store.WriteStagingJournal(repairJournal);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Quarantine deserialization/validation must reject pinned ordinary files outside AllowedFiles or with mismatched digests.
        var digestA = new string('a', 64);
        var digestB = new string('b', 64);
        var baseJournal = new StagingJournal(
            1,
            "1.2.0",
            1,
            42,
            [new("bin/switchboard-root", digestA)],
            Clock.GetUtcNow(),
            QuarantineName: ".removing-0123456789abcdef0123456789abcdef",
            ValidatedDirectories: [new(-1, "bin", 1, 1)],
            ValidatedFiles: [new("bin/switchboard-root", 1, 2, 10, digestA)]);
        s.Store.WriteStagingJournal(baseJournal);

        var mismatchedDigest = baseJournal with
        {
            ValidatedFiles = [new("bin/switchboard-root", 1, 2, 10, digestB)],
        };
        Assert.Throws<InvalidDataException>(() => s.Store.WriteStagingJournal(mismatchedDigest));

        var unlistedFile = baseJournal with
        {
            ValidatedFiles = [new("bin/switchboard-daemon", 1, 3, 10, digestA)],
        };
        Assert.Throws<InvalidDataException>(() => s.Store.WriteStagingJournal(unlistedFile));

        var unlistedDir = baseJournal with
        {
            ValidatedDirectories = [new(-1, "dashboard", 1, 4)],
            ValidatedFiles = [],
        };
        Assert.Throws<InvalidDataException>(() => s.Store.WriteStagingJournal(unlistedDir));

        // Conditional upgrade plan after rollback warns that Previous is pruned only unless reinstalling it.
        s.Store.DeleteStagingJournal();
        Success(s.Installer.Rollback(new()));
        var livePlan = s.Installer.Plan(InstallOperation.Upgrade, new()).Value;
        Assert.Contains("Prune 1.1.0 after successful verification unless reinstalling 1.1.0.", livePlan, StringComparison.Ordinal);
        var reusePlan = s.Installer.Plan(InstallOperation.Upgrade, new(Version: "1.1.0")).Value;
        Assert.DoesNotContain("Prune 1.1.0", reusePlan, StringComparison.Ordinal);
    });

    [Theory]
    [InlineData("missing-root", false)]
    [InlineData("missing-daemon", false)]
    [InlineData("saved-only-root-drift", false)]
    [InlineData("saved-only-daemon-drift", false)]
    [InlineData("missing-root", true)]
    [InlineData("saved-only-root-drift", true)]
    public void LegacyRepairMigratesProvenanceUpfrontWithoutPromotingMissingOrDriftedCurrentPlists(
        string currentFault,
        bool absentPrevious) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var backup100 = s.Layout.RootPrefix + "/backup-1.0.0";
        CopyDirectory(s.Release("1.0.0"), backup100);
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        File.Delete(s.Layout.ReleaseProvenancePath);
        if (absentPrevious)
        {
            Directory.Delete(s.Release("1.0.0"), recursive: true);
        }

        var savedRoot = s.Release("1.1.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";
        var savedDaemon = s.Release("1.1.0") + "/launchd/" + LaunchdJobRenderer.DaemonLabel + ".plist";
        var expectedNullRoot = currentFault is "missing-root" or "saved-only-root-drift";
        switch (currentFault)
        {
            case "missing-root":
                File.Delete(savedRoot);
                break;
            case "missing-daemon":
                File.Delete(savedDaemon);
                break;
            case "saved-only-root-drift":
                OverwriteSameSizeInPlace(savedRoot, 'D');
                break;
            case "saved-only-daemon-drift":
                OverwriteSameSizeInPlace(savedDaemon, 'D');
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(currentFault));
        }

        // Fail repair right after upfront legacy migration, before PendingRegeneration or any saved plist is written.
        var provenanceWrites = 0;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseProvenancePath && ++provenanceWrites == 2)
            {
                throw new IOException("Simulated failure immediately after legacy repair upfront migration.");
            }
        };

        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        s.Files.BeforePlaceFileAction = null;

        // Upfront migration MUST already have persisted BOTH Current (with null for missing/drifted plist,
        // never promoting unverified saved bytes!) AND Previous (original identity or AbsentPreviousVersion).
        var migrated = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Null(migrated.PendingRegeneration);
        Assert.Equal("1.1.0", migrated.Current.Version);
        if (expectedNullRoot)
        {
            Assert.Null(migrated.Current.RootPlistSha256Hex);
            Assert.NotNull(migrated.Current.DaemonPlistSha256Hex);
        }
        else
        {
            Assert.NotNull(migrated.Current.RootPlistSha256Hex);
            Assert.Null(migrated.Current.DaemonPlistSha256Hex);
        }

        if (absentPrevious)
        {
            Assert.Null(migrated.Previous);
            Assert.Equal("1.0.0", migrated.AbsentPreviousVersion);
        }
        else
        {
            Assert.Equal("1.0.0", migrated.Previous?.Version);
        }

        // Replace Previous under a new inode (or plant 1.0.0 if absent) before retry.
        if (Directory.Exists(s.Release("1.0.0")))
        {
            Directory.Delete(s.Release("1.0.0"), recursive: true);
        }

        CopyDirectory(backup100, s.Release("1.0.0"));

        // Intervening engine override MUST refuse before touching files or stopping services.
        var (overridePath, overridePin) = s.OverrideFile();
        var opsBeforeEngine = s.Files.Operations.Count;
        var engineRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, overridePin).Error);
        Assert.Contains("Incomplete recorded launchd plist digests", engineRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeEngine),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.False(File.Exists(s.Release("1.1.0") + "/engine/override-" + overridePin));

        // Failing repair mid-Prepare (before placing the unconverged plist) MUST persist
        // PendingRegeneration and refuse non-repair operations until repair completes cleanly.
        var unconvergedPlistPath = expectedNullRoot ? savedRoot : savedDaemon;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == unconvergedPlistPath)
            {
                throw new IOException("Simulated mid-Prepare failure during repair.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        s.Files.BeforePlaceFileAction = null;
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.PendingRegeneration?.Version);
        var interruptedRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, overridePin).Error);
        Assert.Contains("previous launchd plist regeneration for release 1.1.0 was interrupted", interruptedRefusal.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(s.Release("1.1.0") + "/engine/override-" + overridePin));

        // Retry repair: regenerates Current's plists cleanly while preserving Previous's original identity/absence.
        Success(s.Installer.Repair(new()));
        var repaired = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Null(repaired.PendingRegeneration);
        Assert.NotNull(repaired.Current.RootPlistSha256Hex);
        Assert.NotNull(repaired.Current.DaemonPlistSha256Hex);

        // Subsequent upgrade to 1.2.0 must NOT delete the replaced or planted 1.0.0 directory.
        if (absentPrevious)
        {
            Success(s.Installer.Upgrade(new(Version: "1.2.0")));
            Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));
        }
        else
        {
            var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
            Assert.Contains("Release 1.2.0 remains committed", refusal.Message, StringComparison.Ordinal);
            Assert.Contains("1.0.0", refusal.Message, StringComparison.Ordinal);
            Assert.True(File.Exists(s.Release("1.0.0") + "/bin/switchboard-root"));
        }
    });

    [Theory]
    [InlineData(LaunchdJobRenderer.RootLabel)]
    [InlineData(LaunchdJobRenderer.DaemonLabel)]
    public void RetainedReleaseReusePreflightsMissingPlistsAndRecoversAcrossBothSidesOfCommit(string missingLabel) => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var source100 = s.SignedSource(key, "1.0.0", 7, sourceDir: s.Layout.RootPrefix + "/src-1.0.0");
        var source110 = s.SignedSource(key, "1.1.0", 8, sourceDir: s.Layout.RootPrefix + "/src-1.1.0");
        Success(installer.Install(source100));
        Success(installer.Upgrade(source110));
        Success(installer.Rollback(new()));
        Assert.Equal("1.0.0", s.State.Current.Version);
        Assert.Equal("1.1.0", s.State.Previous?.Version);

        // Simulate legacy migration observing 1.1.0 (Previous) with one missing saved plist.
        var missingPlist = s.Release("1.1.0") + "/launchd/" + missingLabel + ".plist";
        File.Delete(s.Layout.ReleaseProvenancePath);
        File.Delete(missingPlist);
        Success(installer.Repair(new()));
        var provWithNull = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Null(missingLabel == LaunchdJobRenderer.RootLabel
            ? provWithNull.Previous?.RootPlistSha256Hex
            : provWithNull.Previous?.DaemonPlistSha256Hex);

        // 1. Occupied omitted path MUST be refused before modifying saved files or stopping services.
        const string occupant = "administrator file placed at absent retained plist path";
        File.WriteAllText(missingPlist, occupant);
        var opsBeforeOccupied = s.Files.Operations.Count;
        var occupiedRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("Refusing to overwrite an unrecorded file", occupiedRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeOccupied),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(occupant, File.ReadAllText(missingPlist));
        File.Delete(missingPlist);

        // 1b. Outgoing Daemon drift during retained reuse MUST be refused in read-only Pass 1 BEFORE placing
        // any missing retained Root/Daemon plist (leaving missingPlist absent and PendingRegeneration cleared).
        var liveDaemonBeforeDrift = File.ReadAllBytes(s.Layout.DaemonPlistPath);
        File.WriteAllText(s.Layout.DaemonPlistPath, "<plist>drifted-outgoing-daemon</plist>");
        var driftRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("drifted", driftRefusal.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(missingPlist));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        File.WriteAllBytes(s.Layout.DaemonPlistPath, liveDaemonBeforeDrift);

        // 1c. Failure during launchd activation AND failed compensation right after missing plist placement
        // MUST leave durable PendingRegeneration so subsequent Repair cleans the installer-created plist
        // cleanly and allows retained reuse to succeed without getting stuck.
        s.Files.FailLoadServiceJob = true;
        var launchdFailed = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("rollback failed", launchdFailed.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(missingPlist));
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.PendingRegeneration?.Version);
        s.Files.FailLoadServiceJob = false;
        Success(installer.Repair(new()));
        Assert.False(File.Exists(missingPlist));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);

        // 1d. Competing byte-identical administrator plist appearing right before RENAME_EXCL MUST be refused
        // and its exact inode MUST survive both compensation and subsequent repair (including simulated crash recovery).
        var renderedXml = missingLabel == LaunchdJobRenderer.RootLabel
            ? LaunchdJobRenderer.RenderRootDaemonPlist(s.Layout)
            : LaunchdJobRenderer.RenderDaemonPlist(s.Layout);
        var renderedBytes = Encoding.UTF8.GetBytes(renderedXml);
        var renderedSha = Convert.ToHexStringLower(SHA256.HashData(renderedBytes));
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == missingPlist)
            {
                File.WriteAllBytes(missingPlist, renderedBytes);
                File.SetUnixFileMode(missingPlist, (UnixFileMode)Modes.PrivateFile);
            }
        };
        var exclRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("Refusing to overwrite an existing file", exclRefusal.Message, StringComparison.Ordinal);
        s.Files.BeforePlaceFileAction = null;
        Assert.True(File.Exists(missingPlist));
        var competingInodeBefore = FileInodeOf(missingPlist);
        Assert.Equal(renderedBytes, File.ReadAllBytes(missingPlist));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);

        // Simulate a crash right at EEXIST (leaving PendingRegeneration with our temp file's different inode):
        // Repair MUST preserve the competing byte-identical file's exact inode and clear PendingRegeneration.
        var provBeforeCrash = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var simulatedPending = missingLabel == LaunchdJobRenderer.RootLabel
            ? new PendingPlistRegeneration(
                "1.1.0",
                renderedSha,
                null,
                RootWasAbsent: true,
                DaemonWasAbsent: false,
                RootPlistDevice: competingInodeBefore.Device,
                RootPlistInode: competingInodeBefore.Inode + 9999)
            : new PendingPlistRegeneration(
                "1.1.0",
                null,
                renderedSha,
                RootWasAbsent: false,
                DaemonWasAbsent: true,
                DaemonPlistDevice: competingInodeBefore.Device,
                DaemonPlistInode: competingInodeBefore.Inode + 9999);
        s.Store.WriteReleaseProvenance(provBeforeCrash with { PendingRegeneration = simulatedPending });
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        Assert.True(File.Exists(missingPlist));
        Assert.Equal(competingInodeBefore, FileInodeOf(missingPlist));
        Assert.Equal(renderedBytes, File.ReadAllBytes(missingPlist));
        File.Delete(missingPlist);

        // 1e (R16-B2): Drifted launchd/ directory permissions (0755 instead of 0700) on retained release MUST be
        // refused in Pass 1 BEFORE placing missingPlist, writing PendingRegeneration, or stopping services.
        var retainedLaunchdDir = s.Release("1.1.0") + "/launchd";
        File.SetUnixFileMode(retainedLaunchdDir, (UnixFileMode)Modes.PublicDir);
        var opsBeforeDirDrift = s.Files.Operations.Count;
        var dirDriftRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("unexpected ownership or permissions", dirDriftRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeDirDrift),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.False(File.Exists(missingPlist));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        File.SetUnixFileMode(retainedLaunchdDir, (UnixFileMode)Modes.PrivateDir);

        // 2. Unoccupied omitted path interrupted BEFORE release-state.json commit with SUCCESSFUL compensation:
        // compensation restores 1.0.0, deletes only the rendered plist it placed, and keeps null in provenance.
        var injectedPreSuccess = false;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath && !injectedPreSuccess)
            {
                injectedPreSuccess = true;
                throw new IOException("Simulated pre-commit failure during retained reuse.");
            }
        };
        var preCommitRolledBack = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.DoesNotContain("rollback failed", preCommitRolledBack.Message, StringComparison.Ordinal);
        s.Files.BeforePlaceFileAction = null;
        Assert.False(File.Exists(missingPlist));
        Assert.Null(missingLabel == LaunchdJobRenderer.RootLabel
            ? s.Store.ReadReleaseProvenance()?.Previous?.RootPlistSha256Hex
            : s.Store.ReadReleaseProvenance()?.Previous?.DaemonPlistSha256Hex);

        // 3. Unoccupied omitted path interrupted BEFORE release-state.json commit with FAILED compensation:
        // PendingRegeneration + staging-journal.json reconcile cleanly on repair by removing the uncommitted
        // installer-placed plist via DeleteVerifiedReleaseFile and restoring null in provenance.
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated pre-commit crash during retained reuse.");
            }
        };
        Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Equal("1.1.0", s.Store.ReadStagingJournal()?.RegeneratedPlistsForVersion);
        Assert.Equal("1.1.0", s.Store.ReadReleaseProvenance()?.PendingRegeneration?.Version);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        Assert.False(File.Exists(missingPlist));
        Assert.Null(missingLabel == LaunchdJobRenderer.RootLabel
            ? s.Store.ReadReleaseProvenance()?.Previous?.RootPlistSha256Hex
            : s.Store.ReadReleaseProvenance()?.Previous?.DaemonPlistSha256Hex);

        // 4. Unoccupied omitted path interrupted AFTER release-state.json commit (before provenance write):
        // next repair promotes complete 1.1.0 provenance cleanly without conflict.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var postCommitWarning = Assert.IsType<UnavailableError>(installer.Upgrade(source110).Error);
        Assert.Contains("Release 1.1.0 remains committed", postCommitWarning.Message, StringComparison.Ordinal);
        Assert.Equal("1.1.0", s.Store.ReadStagingJournal()?.RegeneratedPlistsForVersion);
        Success(installer.Repair(new()));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        Assert.True(File.Exists(missingPlist));
        Assert.NotNull(s.Store.ReadReleaseProvenance()?.Current.RootPlistSha256Hex);
        Assert.NotNull(s.Store.ReadReleaseProvenance()?.Current.DaemonPlistSha256Hex);
    });

    [Fact]
    public void RepairWithExistingSameVersionJournalAndSuccessfulCompensationConvergesWithoutConflict() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        s.MarkOriginalJobs();
        var oldProvenance = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());

        // Seed an existing same-version journal for Current 1.0.0 holding the older H1 digests (as left by FailNextStagingJournalDelete).
        s.Store.WriteStagingJournal(new(
            1,
            "1.0.0",
            oldProvenance.Current.RootDevice,
            oldProvenance.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(
                s.State.Current,
                oldProvenance.Current.RootPlistSha256Hex,
                oldProvenance.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow()));

        // One-shot failure before release-state.json write during Repair, allowing compensation to SUCCEED on regenerated H2.
        var injected = false;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath && !injected)
            {
                injected = true;
                throw new IOException("Simulated one-shot release-state.json failure during repair.");
            }
        };

        var failed = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.DoesNotContain("rollback failed", failed.Message, StringComparison.Ordinal);
        s.Files.BeforePlaceFileAction = null;

        // Provenance and same-version journal MUST now both agree on regenerated H2, with pending markers cleared.
        var afterCompensation = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.NotEqual(oldProvenance.Current.RootPlistSha256Hex, afterCompensation.Current.RootPlistSha256Hex);
        var remainingJournal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Null(remainingJournal.PendingProvenance);
        Assert.Null(remainingJournal.RegeneratedPlistsForVersion);

        // Both subsequent Repair and Upgrade must converge cleanly with zero digest conflict.
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2 (R15-B1): Interrupted Repair AFTER activation (before PersistPendingProvenanceBeforeCommit)
        // with an existing same-version H1 journal: a non-repair operation (EngineSetBinary) adopts converged H2
        // AND updates the same-version journal crash-consistently so subsequent Repair and Upgrade never conflict.
        s.MarkOriginalJobs();
        var oldH1Prov = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        s.Store.WriteStagingJournal(new(
            1,
            "1.0.0",
            oldH1Prov.Current.RootDevice,
            oldH1Prov.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(
                s.State.Current,
                oldH1Prov.Current.RootPlistSha256Hex,
                oldH1Prov.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow()));
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.StagingJournalPath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated crash after repair activation before PersistPendingProvenanceBeforeCommit.");
            }
        };
        var interruptedRepair = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("rollback failed", interruptedRepair.Message, StringComparison.Ordinal);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.PendingRegeneration?.Version);

        // Non-repair operation adopts H2 and updates same-version staging-journal.json crash-consistently.
        var (overridePath, overridePin) = s.OverrideFile();
        Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingRegeneration);
        Assert.NotEqual(oldH1Prov.Current.RootPlistSha256Hex, s.Store.ReadReleaseProvenance()?.Current.RootPlistSha256Hex);
        Success(s.Installer.EngineResetBinary());

        // Subsequent Repair and Upgrade converge cleanly with zero digest conflict.
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void InterruptedEngineOverrideCleansTrackedOverridesOnRepairAndRetirementWhileProtectingUnknownFiles() => Rehearse(s =>
    {
        // Part 1: Crash after candidate placement (before engine selection commits) leaves abandoned override-<pin1>.
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var (overridePath1, pin1) = s.OverrideFile();
        var overrideDest1 = s.Release("1.0.0") + "/engine/override-" + pin1;
        s.Files.RejectConfiguration = true;
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin1)
            {
                throw new IOException("Simulated crash immediately after placing override candidate.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath1, pin1).Error);
        s.Files.RejectConfiguration = false;
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest1));
        Assert.Equal(pin1, s.Store.ReadReleaseProvenance()!.PendingOverride?.Sha256Hex);
        Assert.Null(s.Store.ReadReleaseProvenance()!.Current.TrackedOverrideSha256s);

        // Repair reconciles and deletes the tracked abandoned override cleanly.
        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(overrideDest1));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Current.TrackedOverrideSha256s);

        // Part 2: Crash after engine-reset commits (before old override removal) leaves relinquished override-<pin1>.
        Success(s.Installer.EngineSetBinary(overridePath1, pin1));
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin1)
            {
                throw new IOException("Simulated crash after reset commit before old override deletion.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineResetBinary().Error);
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.Equal(EngineBinarySource.Bundled, s.State.Current.Engine.Source);
        Assert.True(File.Exists(overrideDest1));
        Assert.Contains(pin1, s.Store.ReadReleaseProvenance()!.Current.TrackedOverrideSha256s!);

        // Upgrading directly through 1.1.0 and 1.2.0 reconciles and retires 1.0.0 cleanly without obstruction.
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        Assert.False(File.Exists(overrideDest1));
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        Assert.False(Directory.Exists(s.Release("1.0.0")));

        // Part 3: An administrator-created unknown override-* file MUST stay protected through repair and retirement.
        var unknownBytes = "administrator unknown override file"u8.ToArray();
        var unknownPin = Convert.ToHexStringLower(SHA256.HashData(unknownBytes));
        var unknownPath = s.Release("1.1.0") + "/engine/override-" + unknownPin;
        File.WriteAllBytes(unknownPath, unknownBytes);
        File.SetUnixFileMode(unknownPath, (UnixFileMode)Modes.PublicDir);

        Success(s.Installer.Repair(new()));
        Assert.Equal(unknownBytes, File.ReadAllBytes(unknownPath));

        var retireRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.3.0")).Error);
        Assert.Contains("Release 1.3.0 remains committed", retireRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.0", retireRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(unknownBytes, File.ReadAllBytes(unknownPath));
    });

    [Fact]
    public void RollbackAndRetainedReuseRefuseReplacementDirectoryIdentityAndConflictingAbsence() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var source100 = s.SignedSource(key, "1.0.0", 7, sourceDir: s.Layout.RootPrefix + "/src-1.0.0");
        var source110 = s.SignedSource(key, "1.1.0", 8, sourceDir: s.Layout.RootPrefix + "/src-1.1.0");
        Success(installer.Install(source100));
        Success(installer.Upgrade(source110));

        // Replace Previous 1.0.0 with authentic copies under a new inode: Rollback must refuse before stopping services.
        var copy100 = s.Layout.RootPrefix + "/copy-1.0.0";
        CopyDirectory(s.Release("1.0.0"), copy100);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        CopyDirectory(copy100, s.Release("1.0.0"));

        var opsBeforeRollback = s.Files.Operations.Count;
        var rollbackRefusal = Assert.IsType<UnavailableError>(installer.Rollback(new()).Error);
        Assert.Contains("directory identity", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeRollback),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));

        // Conflicting explicit AbsentPreviousVersion in provenance vs positive PendingRetirement in journal fails closed.
        var prov = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        var absentProv = prov with { Previous = null, AbsentPreviousVersion = "1.0.0" };
        s.Store.WriteReleaseProvenance(absentProv);
        s.Store.WriteStagingJournal(new(
            1,
            "1.1.0",
            prov.Current.RootDevice,
            prov.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(s.State.Current, prov.Current.RootPlistSha256Hex, prov.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow(),
            PendingRetirement: new(
                "1.0.0",
                prov.Previous!.RootDevice,
                prov.Previous.RootInode,
                ReleaseStaging.ExpectedAllowedFiles(s.State.Previous!, prov.Previous.RootPlistSha256Hex, prov.Previous.DaemonPlistSha256Hex))));
        var conflict = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("Conflicting presence and absence records", conflict.Message, StringComparison.Ordinal);

        // Clean state: verify retained-reuse Upgrade against a replaced Previous directory also refuses early.
        s.Store.DeleteStagingJournal();
        s.Store.WriteReleaseProvenance(prov);
        // Restore 1.0.0 original identity by rolling back from a fresh install->upgrade->rollback sequence.
        var freshRoot = s.Layout.RootPrefix + "/reuse-identity";
        var s2 = new Sandbox(freshRoot);
        var installer2 = s2.WithTrust(key);
        var src2_100 = s2.SignedSource(key, "1.0.0", 17, sourceDir: freshRoot + "/src-1.0.0");
        var src2_110 = s2.SignedSource(key, "1.1.0", 18, sourceDir: freshRoot + "/src-1.1.0");
        Success(installer2.Install(src2_100));
        Success(installer2.Upgrade(src2_110));
        Success(installer2.Rollback(new()));
        var copy110 = freshRoot + "/copy-1.1.0";
        CopyDirectory(s2.Release("1.1.0"), copy110);
        Directory.Delete(s2.Release("1.1.0"), recursive: true);
        CopyDirectory(copy110, s2.Release("1.1.0"));
        var opsBeforeReuse = s2.Files.Operations.Count;
        var reuseRefusal = Assert.IsType<UnavailableError>(installer2.Upgrade(src2_110).Error);
        Assert.Contains("Retained release directory identity for 1.1.0 does not match", reuseRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s2.Files.Operations.Skip(opsBeforeReuse),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
    });

    [Fact]
    public void RepairEarlyFailureWithOrphanUpgradeJournalAndSuccessfulCompensationConvergesWithoutConflict() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.MarkOriginalJobs();
        var old110Prov = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());

        // Interrupt Upgrade 1.2.0 right before release-state.json commit with failed compensation so
        // staging-journal.json belongs to 1.2.0 and carries PendingProvenance.Previous = 1.1.0/H1 + PendingRetirement = 1.0.0.
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == s.Layout.ReleaseStatePath)
            {
                s.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated pre-commit crash during upgrade 1.2.0.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        s.Files.FailLoadServiceJob = false;
        Assert.Equal("1.2.0", s.Store.ReadStagingJournal()?.Version);
        Assert.Equal(old110Prov.Current.RootPlistSha256Hex, s.Store.ReadStagingJournal()?.PendingProvenance?.Previous?.RootPlistSha256Hex);

        // Run Repair (which regenerates 1.1.0 to H2) with a one-shot health failure so compensation succeeds on H2.
        s.Files.FailNextTlsCheck = true;
        var repairFailed = Assert.IsType<TimeoutError>(s.Installer.Repair(new()).Error);
        Assert.DoesNotContain("rollback failed", repairFailed.Message, StringComparison.Ordinal);

        // Provenance must now hold H2 (PendingRegeneration cleared), while 1.2.0 orphan remains tracked with obsolete PendingProvenance cleared.
        var afterCompensation = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.NotEqual(old110Prov.Current.RootPlistSha256Hex, afterCompensation.Current.RootPlistSha256Hex);
        Assert.Null(afterCompensation.PendingRegeneration);
        var orphanJournal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.2.0", orphanJournal.Version);
        Assert.Null(orphanJournal.PendingProvenance);

        // Next Repair and Upgrade must both converge cleanly with zero digest conflict.
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.2.0")));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2 (R15-B2): Slot reversal with an unrelated orphan journal carrying PendingRetirement=A/H1.
        // Start from A=1.0.0 (H1) -> Upgrade B=1.1.0 -> interrupted Upgrade C=1.2.0 (journal has PendingRetirement=1.0.0/H1)
        // -> Rollback to A=1.0.0 -> Repair A to H2 with one-shot health failure (compensation succeeds on H2)
        // -> subsequent Repair and Upgrade converge without H1/H2 conflict while still pruning orphan C.
        var revRoot = s.Layout.RootPrefix + "/slot-reversal";
        var s2 = new Sandbox(revRoot);
        Success(s2.Installer.Install(new(Version: "1.0.0")));
        s2.MarkOriginalJobs();
        var old100Prov = Assert.IsType<ReleaseProvenance>(s2.Store.ReadReleaseProvenance());
        Success(s2.Installer.Upgrade(new(Version: "1.1.0")));
        s2.Files.BeforePlaceFileAction = path =>
        {
            if (path == s2.Layout.ReleaseStatePath)
            {
                s2.Files.FailLoadServiceJob = true;
                throw new IOException("Simulated pre-commit crash during upgrade 1.2.0.");
            }
        };
        Assert.IsType<UnavailableError>(s2.Installer.Upgrade(new(Version: "1.2.0")).Error);
        s2.Files.BeforePlaceFileAction = null;
        s2.Files.FailLoadServiceJob = false;
        Assert.Equal("1.2.0", s2.Store.ReadStagingJournal()?.Version);
        Assert.Equal("1.0.0", s2.Store.ReadStagingJournal()?.PendingRetirement?.Version);

        // Roll back to A=1.0.0 (preserving orphan C=1.2.0 while clearing obsolete PendingRetirement=1.0.0).
        // First restore B=1.1.0's active links so Rollback sees a consistent B selection, matching R15-B2.
        s2.Files.SetSymlinkAtomically(s2.Layout.CurrentLinkPath, s2.Release("1.1.0"));
        s2.Store.WriteEngineBinaryState(s2.State.Current.Engine.Validate());
        Success(s2.Installer.Rollback(new()));
        s2.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.Equal("1.2.0", s2.Store.ReadStagingJournal()?.Version);
        Assert.Null(s2.Store.ReadStagingJournal()?.PendingRetirement);

        // Even if PendingRetirement=1.0.0/H1 were still present on the C orphan journal right before Repair A,
        // Repair A (to H2) with one-shot health failure must clear it and converge cleanly.
        var cJournal = Assert.IsType<StagingJournal>(s2.Store.ReadStagingJournal());
        s2.Store.WriteStagingJournal(cJournal with
        {
            PendingRetirement = new(
                "1.0.0",
                old100Prov.Current.RootDevice,
                old100Prov.Current.RootInode,
                ReleaseStaging.ExpectedAllowedFiles(
                    s2.State.Current,
                    old100Prov.Current.RootPlistSha256Hex,
                    old100Prov.Current.DaemonPlistSha256Hex),
                RequireSignedCorePayload: true),
        });
        s2.Files.FailNextTlsCheck = true;
        var slotRepairFailed = Assert.IsType<TimeoutError>(s2.Installer.Repair(new()).Error);
        Assert.DoesNotContain("rollback failed", slotRepairFailed.Message, StringComparison.Ordinal);
        Assert.NotEqual(old100Prov.Current.RootPlistSha256Hex, s2.Store.ReadReleaseProvenance()?.Current.RootPlistSha256Hex);
        Assert.Equal("1.2.0", s2.Store.ReadStagingJournal()?.Version);
        Assert.Null(s2.Store.ReadStagingJournal()?.PendingRetirement);
        Assert.Null(s2.Store.ReadStagingJournal()?.PendingProvenance);

        Success(s2.Installer.Repair(new()));
        Assert.False(Directory.Exists(s2.Release("1.2.0")));
        Assert.Null(s2.Store.ReadStagingJournal());
        Success(s2.Installer.Upgrade(new(Version: "1.2.0")));
        s2.AssertSelection("1.2.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void StalePendingReleaseJournalPreservesNewerEngineOverrideTrackingAndReportsCommittedCleanupError() => Rehearse(s =>
    {
        // Part 1: Upgrade 1.1.0 fails staging-journal deletion (leaving stale PendingProvenance), then interrupted set-binary.
        Success(s.Installer.Install(new(Version: "1.0.0")));
        s.Files.FailNextStagingJournalDelete = true;
        Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Equal("1.1.0", s.Store.ReadStagingJournal()?.Version);

        var (overridePath1, pin1) = s.OverrideFile();
        var overrideDest1 = s.Release("1.1.0") + "/engine/override-" + pin1;
        s.Files.RejectConfiguration = true;
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin1)
            {
                throw new IOException("Simulated interruption after placing override candidate.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath1, pin1).Error);
        s.Files.RejectConfiguration = false;
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest1));
        Assert.Equal(pin1, s.Store.ReadReleaseProvenance()!.PendingOverride?.Sha256Hex);

        // Repair plan reports the tracked abandoned override cleanup, and Repair cleans both override and stale journal.
        var repairPlan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Contains($"Clean up abandoned engine override {pin1} in release 1.1.0 after verification.", repairPlan, StringComparison.Ordinal);
        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(overrideDest1));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Current.TrackedOverrideSha256s);

        // Part 2: Stale journal followed by interrupted reset-binary after engine commit reports committed state clearly.
        Success(s.Installer.EngineSetBinary(overridePath1, pin1));
        var staleProv = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        s.Store.WriteStagingJournal(new(
            1,
            "1.1.0",
            staleProv.Current.RootDevice,
            staleProv.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(s.State.Current, staleProv.Current.RootPlistSha256Hex, staleProv.Current.DaemonPlistSha256Hex),
            Clock.GetUtcNow(),
            PendingProvenance: staleProv));
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin1)
            {
                throw new IOException("Simulated post-commit old override cleanup failure.");
            }
        };
        var resetWarning = Assert.IsType<UnavailableError>(s.Installer.EngineResetBinary().Error);
        Assert.Contains("remains committed for release 1.1.0", resetWarning.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit engine override cleanup failed", resetWarning.Message, StringComparison.Ordinal);
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest1));
        Assert.Contains(pin1, s.Store.ReadReleaseProvenance()!.Current.TrackedOverrideSha256s!);

        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(overrideDest1));
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        Success(s.Installer.Upgrade(new(Version: "1.3.0")));
        Assert.False(Directory.Exists(s.Release("1.1.0")));
    });

    [Fact]
    public void RetryingTrackedEngineOverrideReusesVerifiedFileRefusesChangedFileAndPublishesExclusively() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var (overridePath, pin) = s.OverrideFile();
        var originalBytes = File.ReadAllBytes(overridePath);
        var overrideDest = s.Release("1.0.0") + "/engine/override-" + pin;

        // Leave a tracked abandoned override-<pin> on disk.
        s.Files.RejectConfiguration = true;
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, _) => throw new IOException("Simulated crash after candidate placement.");
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        s.Files.RejectConfiguration = false;
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest));

        // 1. If administrator edits the tracked destination file, retry MUST refuse without overwriting it.
        var editedBytes = "administrator modified file at tracked override path"u8.ToArray();
        File.WriteAllBytes(overrideDest, editedBytes);
        var changedRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        Assert.Contains("no longer matches the recorded digest", changedRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(editedBytes, File.ReadAllBytes(overrideDest));

        // 1b (R15-B4): If tracked destination has drifted mode (0644 instead of 0755) with identical bytes,
        // BOTH EngineSetBinary and Repair MUST refuse and preserve it intact (consistent with HasPermissions).
        File.WriteAllBytes(overrideDest, originalBytes);
        File.SetUnixFileMode(overrideDest, (UnixFileMode)Modes.PublicFile);
        var opsBeforeModeDrift = s.Files.Operations.Count;
        var modeDriftRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        Assert.Contains("unexpected ownership or permissions", modeDriftRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeModeDrift),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.True(File.Exists(overrideDest));
        Assert.Equal(originalBytes, File.ReadAllBytes(overrideDest));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(overrideDest));
        var repairModeRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", repairModeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(overrideDest));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(overrideDest));

        // 2. When the tracked destination matches exact identity, mode, and digest, retry reuses it without overwriting.
        File.SetUnixFileMode(overrideDest, (UnixFileMode)Modes.PublicDir);
        var opsBeforeReuse = s.Files.Operations.Count;
        Success(s.Installer.EngineSetBinary(overridePath, pin));
        var ops = s.Files.Operations.Skip(opsBeforeReuse).ToList();
        Assert.DoesNotContain(ops, op => op.Contains(overrideDest, StringComparison.Ordinal) &&
            (op.StartsWith("PlaceFileAtomically ", StringComparison.Ordinal) ||
             op.StartsWith("PlaceFileExclusively ", StringComparison.Ordinal)));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);

        // 3. Reset back to bundled, then if a competing file appears right before exclusive publication,
        // RENAME_EXCL MUST refuse intact and leave subsequent repair untouched by the competing file.
        Success(s.Installer.EngineResetBinary());
        Assert.False(File.Exists(overrideDest));
        var competingBytes = "competing file planted before exclusive publish"u8.ToArray();
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == overrideDest)
            {
                File.WriteAllBytes(overrideDest, competingBytes);
            }
        };
        var raceRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        Assert.Contains("Refusing to overwrite an existing file", raceRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(competingBytes, File.ReadAllBytes(overrideDest));
        s.Files.BeforePlaceFileAction = null;
        Success(s.Installer.Repair(new()));
        Assert.Equal(competingBytes, File.ReadAllBytes(overrideDest));
        File.Delete(overrideDest);

        // 3b (R16-B1): Competing BYTE-IDENTICAL 0755 file planted right before RENAME_EXCL + failed compensating
        // provenance write MUST preserve the competing file's exact inode across repair, retry, AND retirement.
        var failCompensatingProvWrite = false;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == overrideDest)
            {
                File.WriteAllBytes(overrideDest, originalBytes);
                File.SetUnixFileMode(overrideDest, (UnixFileMode)Modes.PublicDir);
                failCompensatingProvWrite = true;
            }
            else if (failCompensatingProvWrite && path == s.Layout.ReleaseProvenancePath)
            {
                // First write is beforeExclusiveRename (records our O_EXCL temp file's inode);
                // fail the SECOND write (compensation clearing PendingOverride) to simulate crash at EEXIST.
                failCompensatingProvWrite = false;
                s.Files.BeforePlaceFileAction = p =>
                {
                    if (p == s.Layout.ReleaseProvenancePath)
                    {
                        throw new IOException("Simulated crash during compensation clearing PendingOverride.");
                    }
                };
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        s.Files.BeforePlaceFileAction = null;
        var competingByteIdenticalInode = FileInodeOf(overrideDest);
        var crashedProv = Assert.IsType<ReleaseProvenance>(s.Store.ReadReleaseProvenance());
        Assert.Equal(pin, crashedProv.PendingOverride?.Sha256Hex);
        Assert.NotEqual(competingByteIdenticalInode, crashedProv.PendingOverride?.FileIdentity);
        Assert.Null(crashedProv.Current.TrackedOverrideSha256s);

        // Repair clears stale PendingOverride WITHOUT deleting the competing byte-identical file.
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        Assert.True(File.Exists(overrideDest));
        Assert.Equal(competingByteIdenticalInode, FileInodeOf(overrideDest));
        Assert.Equal(originalBytes, File.ReadAllBytes(overrideDest));

        // Direct retry also refuses the unrecorded competing occupant intact.
        var retryRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        Assert.Contains("Refusing to overwrite an unrecorded file", retryRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(competingByteIdenticalInode, FileInodeOf(overrideDest));

        // Even retirement after two upgrades MUST refuse deleting the competing byte-identical file.
        var retireSandbox = new Sandbox(s.Layout.RootPrefix + "/retire-competing-override");
        Success(retireSandbox.Installer.Install(new(Version: "1.0.0")));
        var (retirePath, retirePin) = retireSandbox.OverrideFile();
        var retireBytes = File.ReadAllBytes(retirePath);
        var retireDest = retireSandbox.Release("1.0.0") + "/engine/override-" + retirePin;
        var retireFailSecond = false;
        retireSandbox.Files.BeforePlaceFileAction = path =>
        {
            if (path == retireDest)
            {
                File.WriteAllBytes(retireDest, retireBytes);
                File.SetUnixFileMode(retireDest, (UnixFileMode)Modes.PublicDir);
                retireFailSecond = true;
            }
            else if (retireFailSecond && path == retireSandbox.Layout.ReleaseProvenancePath)
            {
                retireFailSecond = false;
                retireSandbox.Files.BeforePlaceFileAction = p =>
                {
                    if (p == retireSandbox.Layout.ReleaseProvenancePath)
                    {
                        throw new IOException("Simulated crash clearing PendingOverride.");
                    }
                };
            }
        };
        Assert.IsType<UnavailableError>(retireSandbox.Installer.EngineSetBinary(retirePath, retirePin).Error);
        retireSandbox.Files.BeforePlaceFileAction = null;
        var retireCompetingInode = FileInodeOf(retireDest);
        Success(retireSandbox.Installer.Upgrade(new(Version: "1.1.0")));
        Assert.Equal(retireCompetingInode, FileInodeOf(retireDest));
        var retireCompetingRefusal = Assert.IsType<UnavailableError>(retireSandbox.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", retireCompetingRefusal.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", retireCompetingRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(retireCompetingInode, FileInodeOf(retireDest));
        Assert.Equal(retireBytes, File.ReadAllBytes(retireDest));
        File.Delete(overrideDest);

        // 4a (R15-B3): Successful exclusive publication followed by transient readback failure MUST recognize
        // publication succeeded, clean up the published file cleanly, and allow retry to succeed.
        var threwReadbackOnce = false;
        s.Files.BeforeReadFileAction = path =>
        {
            if (path == overrideDest && !threwReadbackOnce)
            {
                threwReadbackOnce = true;
                throw new IOException("Simulated transient readback error after exclusive publish.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        s.Files.BeforeReadFileAction = null;
        Assert.False(File.Exists(overrideDest));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Current.TrackedOverrideSha256s);
        Success(s.Installer.EngineSetBinary(overridePath, pin));
        Success(s.Installer.EngineResetBinary());

        // 4b (R15-B3): Successful exclusive publication followed by readback failure AND rollback deletion
        // failure MUST retain PendingOverride so subsequent Repair cleans it up cleanly.
        s.Files.BeforeReadFileAction = path =>
        {
            if (path == overrideDest)
            {
                throw new IOException("Simulated readback error after exclusive publish.");
            }
        };
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin)
            {
                throw new IOException("Simulated crash during rollback deletion after publish.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        s.Files.BeforeReadFileAction = null;
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest));
        Assert.Equal(pin, s.Store.ReadReleaseProvenance()!.PendingOverride?.Sha256Hex);
        Success(s.Installer.Repair(new()));
        Assert.False(File.Exists(overrideDest));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        Assert.Null(s.Store.ReadReleaseProvenance()?.Current.TrackedOverrideSha256s);

        // 5 (R16-B2 / R17-B2): Drifted engine/ directory mode (0755 instead of 0700) MUST refuse BOTH
        // engine set-binary AND engine reset-binary BEFORE mutating provenance, placing files, or stopping services.
        var engineDir = s.Release("1.0.0") + "/engine";
        File.SetUnixFileMode(engineDir, (UnixFileMode)Modes.PublicDir);
        var opsBeforeEngineDirDrift = s.Files.Operations.Count;
        var engineDirRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        Assert.Contains("unexpected ownership or permissions", engineDirRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(s.Files.Operations.Skip(opsBeforeEngineDirDrift),
            op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.False(File.Exists(overrideDest));
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);
        File.SetUnixFileMode(engineDir, (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.EngineSetBinary(overridePath, pin));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);

        // Now with AdminOverride active, drift engine/ to 0755 and verify engine reset-binary refuses early.
        File.SetUnixFileMode(engineDir, (UnixFileMode)Modes.PublicDir);
        var opsBeforeResetDirDrift = s.Files.Operations.Count;
        var resetDirRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineResetBinary().Error);
        Assert.Contains("unexpected ownership or permissions", resetDirRefusal.Message, StringComparison.Ordinal);
        var opsAfterResetDirDrift = s.Files.Operations.Skip(opsBeforeResetDirDrift).ToList();
        Assert.DoesNotContain(opsAfterResetDirDrift, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(opsAfterResetDirDrift, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        s.AssertSelection("1.0.0", EngineBinarySource.AdminOverride);
        Assert.Equal(originalBytes, File.ReadAllBytes(overrideDest));
        Assert.Null(s.Store.ReadReleaseProvenance()?.Current.TrackedOverrideSha256s);
        File.SetUnixFileMode(engineDir, (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.EngineResetBinary());
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.False(File.Exists(overrideDest));
    });

    [Theory]
    [InlineData("before-activation")]
    [InlineData("during-activation")]
    [InlineData("before-commit")]
    [InlineData("during-commit")]
    public void ConcurrentTargetDirectoryReplacementDuringCutoverOrBeforeCommitIsRefusedWithoutDeletingReplacement(string phase) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));

        void ReplaceTargetDirectoryWithByteIdenticalCopy(string version, out DirectoryIdentity replacementIdentity)
        {
            var targetDir = s.Release(version);
            var movedAside = s.Layout.RootPrefix + $"/moved-{version}-{Guid.NewGuid():N}";
            Directory.Move(targetDir, movedAside);
            CopyDirectory(movedAside, targetDir);
            // Restore exact installer modes on the byte-identical copy so ONLY directory inode differs.
            File.SetUnixFileMode(targetDir + "/engine", (UnixFileMode)Modes.PrivateDir);
            File.SetUnixFileMode(targetDir + "/launchd", (UnixFileMode)Modes.PrivateDir);
            foreach (var bin in Directory.EnumerateFiles(targetDir + "/bin"))
            {
                File.SetUnixFileMode(bin, (UnixFileMode)Modes.PublicDir);
            }

            foreach (var eng in Directory.EnumerateFiles(targetDir + "/engine"))
            {
                File.SetUnixFileMode(eng, (UnixFileMode)Modes.PublicDir);
            }

            foreach (var plist in Directory.EnumerateFiles(targetDir + "/launchd"))
            {
                File.SetUnixFileMode(plist, (UnixFileMode)Modes.PrivateFile);
            }

            replacementIdentity = Assert.IsType<DirectoryIdentity>(s.Files.ReadDirectoryIdentity(targetDir));
        }

        DirectoryIdentity? replacementId = null;
        var swapped = false;
        var opsBeforeUpgrade = s.Files.Operations.Count;
        switch (phase)
        {
            case "before-activation":
                s.Files.BeforeUnloadServiceJob = label =>
                {
                    if (label == LaunchdJobRenderer.RootLabel && !swapped && Directory.Exists(s.Release("1.1.0")))
                    {
                        swapped = true;
                        ReplaceTargetDirectoryWithByteIdenticalCopy("1.1.0", out var id);
                        replacementId = id;
                    }
                };
                break;
            case "during-activation":
                s.Files.BeforePlaceFileAction = path =>
                {
                    if (path == s.Layout.RootPlistPath && !swapped && Directory.Exists(s.Release("1.1.0")))
                    {
                        swapped = true;
                        ReplaceTargetDirectoryWithByteIdenticalCopy("1.1.0", out var id);
                        replacementId = id;
                    }
                };
                break;
            case "before-commit":
                s.Files.BeforePlaceFileAction = path =>
                {
                    if (path == s.Layout.StagingJournalPath &&
                        s.Files.CheckedReleases.Contains(s.Release("1.1.0")) &&
                        !swapped && Directory.Exists(s.Release("1.1.0")))
                    {
                        swapped = true;
                        ReplaceTargetDirectoryWithByteIdenticalCopy("1.1.0", out var id);
                        replacementId = id;
                    }
                };
                break;
            case "during-commit":
                s.Files.BeforePlaceFileAction = path =>
                {
                    if (path == s.Layout.ReleaseStatePath && !swapped && Directory.Exists(s.Release("1.1.0")))
                    {
                        swapped = true;
                        ReplaceTargetDirectoryWithByteIdenticalCopy("1.1.0", out var id);
                        replacementId = id;
                    }
                };
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(phase));
        }

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.True(swapped);
        Assert.NotNull(replacementId);
        s.Files.BeforeUnloadServiceJob = null;
        s.Files.BeforePlaceFileAction = null;

        // 1.0.0 MUST remain active and committed; replacement 1.1.0 MUST survive compensation intact.
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Assert.Equal("1.0.0", s.Store.ReadReleaseProvenance()?.Current.Version);
        Assert.Equal(replacementId, s.Files.ReadDirectoryIdentity(s.Release("1.1.0")));
        Assert.True(File.Exists(s.Release("1.1.0") + "/bin/switchboard-root"));
        var upgradeOps = s.Files.Operations.Skip(opsBeforeUpgrade).ToList();
        switch (phase)
        {
            case "before-activation":
                Assert.Contains("changed before service activation", refusal.Message, StringComparison.Ordinal);
                Assert.DoesNotContain(upgradeOps,
                    op => op.Contains($"SetSymlinkAtomically {s.Layout.CurrentLinkPath} -> {s.Release("1.1.0")}", StringComparison.Ordinal));
                break;
            case "during-activation":
                Assert.Contains("changed immediately before bootstrapping service job", refusal.Message, StringComparison.Ordinal);
                Assert.DoesNotContain(s.Files.CheckedReleases, r => r == s.Release("1.1.0"));
                break;
            case "before-commit":
                Assert.Contains("changed immediately before committing release state", refusal.Message, StringComparison.Ordinal);
                break;
            case "during-commit":
                Assert.Contains("changed during release state commit", refusal.Message, StringComparison.Ordinal);
                break;
        }

        // Repair keeps 1.0.0 healthy and preserves the unowned replacement 1.1.0 until admin removes it.
        var repairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", repairRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(replacementId, s.Files.ReadDirectoryIdentity(s.Release("1.1.0")));

        // Once the administrator removes the unowned replacement directory, repair and upgrade converge cleanly.
        Directory.Delete(s.Release("1.1.0"), recursive: true);
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void DriftedLaunchdDirectoryRefusesRepairUpgradeRollbackAndEngineChangeBeforeStoppingServices() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        var (overridePath, overridePin) = s.OverrideFile();
        var overrideBytes = File.ReadAllBytes(overridePath);
        Success(s.Installer.EngineSetBinary(overridePath, overridePin));
        s.AssertSelection("1.1.0", EngineBinarySource.AdminOverride);

        // Drift active 1.1.0 launchd/ directory from 0700 to 0755 with all saved plists complete and intact.
        var activeLaunchdDir = s.Release("1.1.0") + "/launchd";
        var savedOverridePath = s.Release("1.1.0") + "/engine/override-" + overridePin;
        File.SetUnixFileMode(activeLaunchdDir, (UnixFileMode)Modes.PublicDir);

        foreach (var attempt in new Func<UnitResult>[]
        {
            () => s.Installer.Repair(new()),
            () => s.Installer.Upgrade(new(Version: "1.2.0")),
            () => s.Installer.Rollback(new()),
            () => s.Installer.EngineResetBinary(),
        })
        {
            var opsBefore = s.Files.Operations.Count;
            var refusal = Assert.IsType<UnavailableError>(attempt().Error);
            Assert.Contains("unexpected ownership or permissions", refusal.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("rollback failed", refusal.Message, StringComparison.Ordinal);
            var ops = s.Files.Operations.Skip(opsBefore).ToList();
            Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
            Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
            s.AssertSelection("1.1.0", EngineBinarySource.AdminOverride);
            Assert.Equal(overrideBytes, File.ReadAllBytes(savedOverridePath));
        }

        // Reset cleanly once 0700 is restored, then verify EngineSetBinary also refuses drifted launchd/ early.
        File.SetUnixFileMode(activeLaunchdDir, (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.EngineResetBinary());
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        File.SetUnixFileMode(activeLaunchdDir, (UnixFileMode)Modes.PublicDir);
        var opsBeforeSet = s.Files.Operations.Count;
        var setRefusal = Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, overridePin).Error);
        Assert.Contains("unexpected ownership or permissions", setRefusal.Message, StringComparison.Ordinal);
        var opsAfterSet = s.Files.Operations.Skip(opsBeforeSet).ToList();
        Assert.DoesNotContain(opsAfterSet, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(opsAfterSet, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        Assert.False(File.Exists(savedOverridePath));
        File.SetUnixFileMode(activeLaunchdDir, (UnixFileMode)Modes.PrivateDir);

        // Drift retained Previous 1.0.0 launchd/ directory (with complete saved plists!) from 0700 to 0755:
        // Rollback MUST refuse before stopping either running service.
        var prevLaunchdDir = s.Release("1.0.0") + "/launchd";
        File.SetUnixFileMode(prevLaunchdDir, (UnixFileMode)Modes.PublicDir);
        var opsBeforeRollback = s.Files.Operations.Count;
        var rollbackRefusal = Assert.IsType<UnavailableError>(s.Installer.Rollback(new()).Error);
        Assert.Contains("unexpected ownership or permissions", rollbackRefusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("rollback failed", rollbackRefusal.Message, StringComparison.Ordinal);
        var opsAfterRollback = s.Files.Operations.Skip(opsBeforeRollback).ToList();
        Assert.DoesNotContain(opsAfterRollback, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(opsAfterRollback, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Restoring 0700 lets Rollback, Repair, and Upgrade all succeed cleanly.
        File.SetUnixFileMode(prevLaunchdDir, (UnixFileMode)Modes.PrivateDir);
        Success(s.Installer.Rollback(new()));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);
        Success(s.Installer.Repair(new()));
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void NewlyStagedTargetPlistExclusiveCollisionPreservesCompetingByteIdenticalFileAcrossCompensationAndRecovery() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var targetRootPlist = s.Release("1.1.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";
        var renderedBytes = Encoding.UTF8.GetBytes(LaunchdJobRenderer.RenderRootDaemonPlist(s.Layout));

        FileIdentity? competingInode = null;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == targetRootPlist && competingInode is null)
            {
                File.WriteAllBytes(targetRootPlist, renderedBytes);
                File.SetUnixFileMode(targetRootPlist, (UnixFileMode)Modes.PrivateFile);
                competingInode = FileInodeOf(targetRootPlist);
            }
        };

        // 1. Immediate EEXIST + compensation MUST preserve the competing byte-identical plist's exact inode.
        var refusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        s.Files.BeforePlaceFileAction = null;
        Assert.NotNull(competingInode);
        Assert.Contains("Refusing to overwrite an existing file", refusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(targetRootPlist));
        Assert.Equal(competingInode, FileInodeOf(targetRootPlist));
        Assert.Equal(renderedBytes, File.ReadAllBytes(targetRootPlist));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);

        // Staging journal records our O_EXCL temp file's distinct (device, inode), never the competing inode.
        var journal = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal("1.1.0", journal.Version);
        var recordedPlist = Assert.Single(journal.AllowedFiles,
            e => e.RelativePath == "launchd/" + LaunchdJobRenderer.RootLabel + ".plist");
        Assert.NotNull(recordedPlist.ExpectedFileIdentity);
        Assert.NotEqual(competingInode, recordedPlist.ExpectedFileIdentity);

        // 2. Subsequent Repair and Upgrade recovery MUST keep refusing and preserving the competing inode.
        var repairRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", repairRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(targetRootPlist));
        Assert.Equal(competingInode, FileInodeOf(targetRootPlist));
        Assert.Equal(renderedBytes, File.ReadAllBytes(targetRootPlist));

        var upgradeRefusal = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("StageReleaseAndVerifyEngineBinary", upgradeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(targetRootPlist));
        Assert.Equal(competingInode, FileInodeOf(targetRootPlist));

        // 3. Once the administrator removes the competing plist, Repair reclaims 1.1.0 cleanly and Upgrade succeeds.
        File.Delete(targetRootPlist);
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(s.Release("1.1.0")));
        Assert.Null(s.Store.ReadStagingJournal());
        Success(s.Installer.Upgrade(new(Version: "1.1.0")));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
    });

    [Theory]
    [InlineData("upgrade")]
    [InlineData("repair")]
    public void PreparationTimeTargetDirectoryReplacementLeavesReplacementDirectoryUntouched(string mode) => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var targetVersion = mode == "upgrade" ? "1.1.0" : "1.0.0";
        var targetDir = s.Release(targetVersion);
        var targetLaunchdDir = targetDir + "/launchd";
        var targetRootPlist = targetLaunchdDir + "/" + LaunchdJobRenderer.RootLabel + ".plist";
        const string sentinelContent = "<plist>replacement-sentinel</plist>";

        var swapped = false;
        FileIdentity? sentinelInode = null;
        DirectoryIdentity? replacementDirId = null;
        var opsBefore = s.Files.Operations.Count;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (path == targetRootPlist && !swapped)
            {
                swapped = true;
                Directory.Move(targetDir, s.Layout.RootPrefix + $"/moved-prep-{targetVersion}");
                Directory.CreateDirectory(targetLaunchdDir);
                File.SetUnixFileMode(targetLaunchdDir, (UnixFileMode)Modes.PrivateDir);
                replacementDirId = s.Files.ReadDirectoryIdentity(targetDir);
                if (mode == "repair")
                {
                    File.WriteAllText(targetRootPlist, sentinelContent);
                    File.SetUnixFileMode(targetRootPlist, (UnixFileMode)Modes.PrivateFile);
                    sentinelInode = FileInodeOf(targetRootPlist);
                }
            }
        };

        var result = mode == "upgrade"
            ? s.Installer.Upgrade(new(Version: "1.1.0"))
            : s.Installer.Repair(new());
        s.Files.BeforePlaceFileAction = null;
        var refusal = Assert.IsType<UnavailableError>(result.Error);
        Assert.True(swapped);
        Assert.NotNull(replacementDirId);
        Assert.Contains("identity does not match provenance", refusal.Message, StringComparison.Ordinal);

        // Zero service stop/start calls occurred, and the replacement launchd/ directory is completely untouched.
        var ops = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        Assert.Equal(replacementDirId, s.Files.ReadDirectoryIdentity(targetDir));
        if (mode == "upgrade")
        {
            Assert.Empty(Directory.EnumerateFileSystemEntries(targetLaunchdDir));
        }
        else
        {
            Assert.Single(Directory.EnumerateFileSystemEntries(targetLaunchdDir));
            Assert.Equal(sentinelInode, FileInodeOf(targetRootPlist));
            Assert.Equal(sentinelContent, File.ReadAllText(targetRootPlist));
        }
    });

    [Fact]
    public void StagingAndPermissionRepairReplacementDirectoriesPreserveSentinelBytesAndInodes() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: s.Layout.RootPrefix + "/src-1.0.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        var v110 = s.SignedSource(key, "1.1.0", sequence: 2, sourceDir: s.Layout.RootPrefix + "/src-1.1.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        Success(installer.Install(v100));

        // Part 1 (R22-B1 staging): Swap .staging-<id> immediately before the first bin/switchboard-root placement
        // with a replacement directory holding a sentinel bin/switchboard-root. Descriptor-relative PlaceReleaseFile
        // MUST reject the changed root identity without overwriting the sentinel, and compensation MUST leave it intact.
        const string stagingSentinel = "staging-replacement-sentinel";
        var swappedStaging = false;
        string? replacementStagingDir = null;
        string? replacementBinPath = null;
        FileIdentity? stagingSentinelInode = null;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (!swappedStaging &&
                path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                path.EndsWith("/bin/switchboard-root", StringComparison.Ordinal))
            {
                swappedStaging = true;
                replacementBinPath = path;
                replacementStagingDir = Path.GetDirectoryName(Path.GetDirectoryName(path)!)!;
                Directory.Move(replacementStagingDir, s.Layout.RootPrefix + "/moved-real-staging");
                Directory.CreateDirectory(replacementStagingDir + "/bin");
                File.WriteAllText(replacementBinPath, stagingSentinel);
                stagingSentinelInode = FileInodeOf(replacementBinPath);
            }
        };

        var stagingRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforePlaceFileAction = null;
        Assert.True(swappedStaging);
        Assert.NotNull(replacementBinPath);
        Assert.NotNull(stagingSentinelInode);
        Assert.Contains("identity does not match provenance", stagingRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(replacementBinPath));
        Assert.Equal(stagingSentinelInode, FileInodeOf(replacementBinPath));
        Assert.Equal(stagingSentinel, File.ReadAllText(replacementBinPath));
        s.AssertSelection("1.0.0", EngineBinarySource.Bundled);

        // Clean up the unowned replacement staging directory so Repair converges cleanly.
        Directory.Delete(replacementStagingDir!, recursive: true);
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2A (R22-B1 / R23-B1): Drift bin/switchboard-root mode to 0644 and swap the entire release root
        // at BeforeRepairPermissionsAction. VerifyReleaseFile MUST refuse before fchmod, preserving sentinel
        // bytes, mode, and inode with zero service activation.
        var activeBin = s.Release("1.0.0") + "/bin/switchboard-root";
        File.SetUnixFileMode(activeBin, (UnixFileMode)Modes.PublicFile);
        const string rootSentinel = "repair-root-replacement-sentinel";
        var swappedRoot = false;
        FileIdentity? rootSentinelInode = null;
        var opsBefore = s.Files.Operations.Count;
        var movedRoot = s.Layout.RootPrefix + "/moved-real-1.0.0";
        s.Files.BeforeRepairPermissionsAction = path =>
        {
            if (!swappedRoot && path == activeBin)
            {
                swappedRoot = true;
                Directory.Move(s.Release("1.0.0"), movedRoot);
                Directory.CreateDirectory(s.Release("1.0.0") + "/bin");
                File.WriteAllText(activeBin, rootSentinel);
                File.SetUnixFileMode(activeBin, (UnixFileMode)Modes.PrivateFile);
                rootSentinelInode = FileInodeOf(activeBin);
            }
        };

        var rootRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        s.Files.BeforeRepairPermissionsAction = null;
        Assert.True(swappedRoot);
        Assert.Contains("identity does not match provenance", rootRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(rootSentinelInode, FileInodeOf(activeBin));
        Assert.Equal(rootSentinel, File.ReadAllText(activeBin));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(activeBin));
        AssertNoServiceActivationSince(s, opsBefore);
        Directory.Delete(s.Release("1.0.0"), recursive: true);
        Directory.Move(movedRoot, s.Release("1.0.0"));

        // Part 2B (R23-B1): Swap ONLY releases/1.0.0/bin/ beneath the UNCHANGED release root.
        const string binDirSentinel = "repair-bindir-replacement-sentinel";
        var swappedBinDir = false;
        FileIdentity? binDirSentinelInode = null;
        var movedBinDir = s.Layout.RootPrefix + "/moved-real-bin";
        opsBefore = s.Files.Operations.Count;
        s.Files.BeforeRepairPermissionsAction = path =>
        {
            if (!swappedBinDir && path == activeBin)
            {
                swappedBinDir = true;
                Directory.Move(s.Release("1.0.0") + "/bin", movedBinDir);
                Directory.CreateDirectory(s.Release("1.0.0") + "/bin");
                File.WriteAllText(activeBin, binDirSentinel);
                File.SetUnixFileMode(activeBin, (UnixFileMode)Modes.PrivateFile);
                binDirSentinelInode = FileInodeOf(activeBin);
            }
        };

        var binDirRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        s.Files.BeforeRepairPermissionsAction = null;
        Assert.True(swappedBinDir);
        Assert.Contains("identity changed", binDirRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(binDirSentinelInode, FileInodeOf(activeBin));
        Assert.Equal(binDirSentinel, File.ReadAllText(activeBin));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(activeBin));
        AssertNoServiceActivationSince(s, opsBefore);
        Directory.Delete(s.Release("1.0.0") + "/bin", recursive: true);
        Directory.Move(movedBinDir, s.Release("1.0.0") + "/bin");

        // Part 2C (R23-B1): Swap ONLY the destination file bin/switchboard-root beneath UNCHANGED root and bin/.
        const string fileSentinel = "repair-file-replacement-sentinel";
        var swappedFile = false;
        FileIdentity? fileSentinelInode = null;
        var movedBinFile = s.Layout.RootPrefix + "/moved-real-switchboard-root";
        opsBefore = s.Files.Operations.Count;
        s.Files.BeforeRepairPermissionsAction = path =>
        {
            if (!swappedFile && path == activeBin)
            {
                swappedFile = true;
                File.Move(activeBin, movedBinFile);
                File.WriteAllText(activeBin, fileSentinel);
                File.SetUnixFileMode(activeBin, (UnixFileMode)Modes.PrivateFile);
                fileSentinelInode = FileInodeOf(activeBin);
            }
        };

        var fileRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        s.Files.BeforeRepairPermissionsAction = null;
        Assert.True(swappedFile);
        Assert.Contains("identity changed", fileRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(fileSentinelInode, FileInodeOf(activeBin));
        Assert.Equal(fileSentinel, File.ReadAllText(activeBin));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(activeBin));
        AssertNoServiceActivationSince(s, opsBefore);
        File.Delete(activeBin);
        File.Move(movedBinFile, activeBin);

        // Restore bin/switchboard-root via Repair cleanly, then test nested dashboard/assets/ directory swap.
        Success(installer.Repair(new()));
        Assert.Equal((UnixFileMode)Modes.PublicDir, File.GetUnixFileMode(activeBin));

        // Part 2D (R23-B1): Drift nested dashboard/assets/app.js mode to 0600 and swap ONLY dashboard/assets/
        // beneath UNCHANGED release root and dashboard/.
        var activeAsset = s.Release("1.0.0") + "/dashboard/assets/app.js";
        File.SetUnixFileMode(activeAsset, (UnixFileMode)Modes.PrivateFile);
        const string assetSentinel = "repair-nested-dashboard-sentinel";
        var swappedAssetsDir = false;
        FileIdentity? assetSentinelInode = null;
        var movedAssetsDir = s.Layout.RootPrefix + "/moved-real-assets";
        opsBefore = s.Files.Operations.Count;
        s.Files.BeforeRepairPermissionsAction = path =>
        {
            if (!swappedAssetsDir && path == activeAsset)
            {
                swappedAssetsDir = true;
                Directory.Move(s.Release("1.0.0") + "/dashboard/assets", movedAssetsDir);
                Directory.CreateDirectory(s.Release("1.0.0") + "/dashboard/assets");
                File.WriteAllText(activeAsset, assetSentinel);
                File.SetUnixFileMode(activeAsset, (UnixFileMode)Modes.PrivateFile);
                assetSentinelInode = FileInodeOf(activeAsset);
            }
        };

        var assetRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        s.Files.BeforeRepairPermissionsAction = null;
        Assert.True(swappedAssetsDir);
        Assert.Contains("identity changed", assetRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(assetSentinelInode, FileInodeOf(activeAsset));
        Assert.Equal(assetSentinel, File.ReadAllText(activeAsset));
        Assert.Equal((UnixFileMode)Modes.PrivateFile, File.GetUnixFileMode(activeAsset));
        AssertNoServiceActivationSince(s, opsBefore);
        Directory.Delete(s.Release("1.0.0") + "/dashboard/assets", recursive: true);
        Directory.Move(movedAssetsDir, s.Release("1.0.0") + "/dashboard/assets");
        Success(installer.Repair(new()));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(activeAsset));

        // Part 2E (R23-B1 same-version repair launchd/): Swap ONLY launchd/ beneath UNCHANGED release root
        // before PlaceReleaseFile overwrites launchd/com.switchboard.root.plist during Repair.
        var savedRootPlist = s.Release("1.0.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";
        const string launchdSentinel = "repair-launchd-subdir-sentinel";
        var swappedLaunchdDir = false;
        FileIdentity? launchdSentinelInode = null;
        var movedLaunchdDir = s.Layout.RootPrefix + "/moved-real-launchd";
        opsBefore = s.Files.Operations.Count;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (!swappedLaunchdDir && path == savedRootPlist)
            {
                swappedLaunchdDir = true;
                Directory.Move(s.Release("1.0.0") + "/launchd", movedLaunchdDir);
                Directory.CreateDirectory(s.Release("1.0.0") + "/launchd");
                File.SetUnixFileMode(s.Release("1.0.0") + "/launchd", (UnixFileMode)Modes.PrivateDir);
                File.WriteAllText(savedRootPlist, launchdSentinel);
                File.SetUnixFileMode(savedRootPlist, (UnixFileMode)Modes.PrivateFile);
                launchdSentinelInode = FileInodeOf(savedRootPlist);
            }
        };

        var launchdRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        s.Files.BeforePlaceFileAction = null;
        Assert.True(swappedLaunchdDir);
        Assert.Contains("parent directory identity changed", launchdRefusal.Message, StringComparison.Ordinal);
        Assert.Equal(launchdSentinelInode, FileInodeOf(savedRootPlist));
        Assert.Equal(launchdSentinel, File.ReadAllText(savedRootPlist));
        AssertNoServiceActivationSince(s, opsBefore);

        static void AssertNoServiceActivationSince(Sandbox sandbox, int startOps)
        {
            var ops = sandbox.Files.Operations.Skip(startOps).ToList();
            Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
            Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        }
    });

    [Theory]
    [InlineData("binary", false)]
    [InlineData("binary", true)]
    [InlineData("bundled-engine", false)]
    [InlineData("bundled-engine", true)]
    [InlineData("copied-override", false)]
    [InlineData("copied-override", true)]
    [InlineData("dashboard-asset", false)]
    [InlineData("dashboard-asset", true)]
    public void StagedPayloadExclusiveCollisionPreservesCompetingFilesAcrossCompensationAndRecovery(
        string payloadKind,
        bool crashBeforeCompensation) => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var src100 = s.Layout.RootPrefix + "/src-1.0.0";
        var src110 = s.Layout.RootPrefix + "/src-1.1.0";
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: src100,
            includeDashboard: true, includeNestedDashboardAsset: true);
        var v110 = s.SignedSource(key, "1.1.0", sequence: 2, sourceDir: src110,
            includeDashboard: true, includeNestedDashboardAsset: true);
        Success(installer.Install(v100));

        string targetRelPath;
        byte[] competingBytes;
        int competingMode;
        if (payloadKind == "copied-override")
        {
            var (overridePath, pin) = s.OverrideFile();
            Success(installer.EngineSetBinary(overridePath, pin));
            targetRelPath = "engine/override-" + pin;
            competingBytes = File.ReadAllBytes(overridePath);
            competingMode = Modes.PublicDir;
        }
        else if (payloadKind == "binary")
        {
            targetRelPath = "bin/switchboard-root";
            competingBytes = File.ReadAllBytes(src110 + "/" + targetRelPath);
            competingMode = Modes.PublicDir;
        }
        else if (payloadKind == "bundled-engine")
        {
            targetRelPath = "engine/mihomo";
            competingBytes = File.ReadAllBytes(src110 + "/" + targetRelPath);
            competingMode = Modes.PublicDir;
        }
        else
        {
            targetRelPath = "dashboard/assets/app.js";
            competingBytes = File.ReadAllBytes(src110 + "/" + targetRelPath);
            competingMode = Modes.PublicFile;
        }

        // Immediately before exclusive placement of the target payload inside .staging-<id>, place a
        // byte-identical, validly permissioned competing file at that exact destination.
        string? competingPath = null;
        FileIdentity? competingInode = null;
        var abortCompensation = false;
        var journalReadsToSkip = 0;
        s.Files.BeforePlaceFileAction = path =>
        {
            if (competingPath is null &&
                path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                path.EndsWith("/" + targetRelPath, StringComparison.Ordinal))
            {
                competingPath = path;
                File.WriteAllBytes(path, competingBytes);
                File.SetUnixFileMode(path, (UnixFileMode)competingMode);
                competingInode = FileInodeOf(path);
                if (crashBeforeCompensation)
                {
                    // Skip the single readback inside WriteStagingJournal (beforeExclusiveRename) so the
                    // simulated crash fires immediately after RENAME_EXCL fails with EEXIST, right when
                    // compensation begins reading staging-journal.json.
                    journalReadsToSkip = 1;
                    abortCompensation = true;
                }
            }
        };

        s.Files.BeforeReadFileAction = path =>
        {
            if (abortCompensation && path == s.Layout.StagingJournalPath)
            {
                if (journalReadsToSkip > 0)
                {
                    journalReadsToSkip--;
                    return;
                }

                abortCompensation = false;
                throw new IOException("Simulated crash immediately after EEXIST before compensation ran.");
            }
        };

        var upgradeFailure = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforePlaceFileAction = null;
        s.Files.BeforeReadFileAction = null;
        Assert.NotNull(competingPath);
        Assert.NotNull(competingInode);
        Assert.Contains("Refusing to overwrite an existing file", upgradeFailure.Message, StringComparison.Ordinal);
        if (crashBeforeCompensation)
        {
            Assert.Contains("Simulated crash immediately after EEXIST before compensation ran.", upgradeFailure.Message, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("filesystem identity does not match the installer record", upgradeFailure.Message, StringComparison.Ordinal);
        }

        Assert.True(File.Exists(competingPath));
        Assert.Equal(competingInode, FileInodeOf(competingPath));
        Assert.Equal(competingBytes, File.ReadAllBytes(competingPath));
        Assert.NotNull(s.Store.ReadStagingJournal());

        // Subsequent repair and upgrade retries MUST both refuse to delete the competing byte-identical file
        // and preserve its original inode and bytes.
        var repairRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("orphaned release 1.1.0 could not be pruned", repairRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(competingPath));
        Assert.Equal(competingInode, FileInodeOf(competingPath));
        Assert.Equal(competingBytes, File.ReadAllBytes(competingPath));

        var retryRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        Assert.Contains("filesystem identity does not match the installer record", retryRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(competingPath));
        Assert.Equal(competingInode, FileInodeOf(competingPath));
        Assert.Equal(competingBytes, File.ReadAllBytes(competingPath));
    });

    [Theory]
    [InlineData("bin", false)]
    [InlineData("bin", true)]
    [InlineData("dashboard/assets", false)]
    [InlineData("dashboard/assets", true)]
    public void StagingDirectoryCreationInterruptionRecoversAndPreservesCompetingDirectories(
        string relDir,
        bool crashBeforeJournal) => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: s.Layout.RootPrefix + "/src-1.0.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        var v110 = s.SignedSource(key, "1.1.0", sequence: 2, sourceDir: s.Layout.RootPrefix + "/src-1.1.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        Success(installer.Install(v100));

        // Part 1 (R24-B1): Simulate process interruption during subdirectory creation either before
        // beforeExclusiveRename persists AllowedDirectories (crashBeforeJournal: true) or after
        // beforeExclusiveRename persists it and before RENAME_EXCL (crashBeforeJournal: false),
        // leaving an empty .install-dir-<32-hex> inside .staging-<id> (or inside dashboard/).
        string? capturedStagingDir = null;
        var abortCompensation = false;
        if (crashBeforeJournal)
        {
            s.Files.BeforeEnsureReleaseDirectoryAction = path =>
            {
                if (capturedStagingDir is null &&
                    path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                    path.EndsWith("/" + relDir, StringComparison.Ordinal))
                {
                    capturedStagingDir = path[..^(relDir.Length + 1)];
                    abortCompensation = true;
                    throw new IOException("Simulated kill before directory journal write.");
                }
            };
        }
        else
        {
            s.Files.BeforePublishReleaseDirectoryAction = (path, _) =>
            {
                if (capturedStagingDir is null &&
                    path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                    path.EndsWith("/" + relDir, StringComparison.Ordinal))
                {
                    capturedStagingDir = path[..^(relDir.Length + 1)];
                    abortCompensation = true;
                    throw new IOException("Simulated kill after directory journal write before RENAME_EXCL.");
                }
            };
        }

        s.Files.BeforeReadFileAction = path =>
        {
            if (abortCompensation && path == s.Layout.StagingJournalPath)
            {
                abortCompensation = false;
                throw new IOException("Simulated kill skipping immediate compensation.");
            }
        };

        Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforeEnsureReleaseDirectoryAction = null;
        s.Files.BeforePublishReleaseDirectoryAction = null;
        s.Files.BeforeReadFileAction = null;
        Assert.NotNull(capturedStagingDir);
        Assert.NotNull(s.Store.ReadStagingJournal());

        // Plant the empty .install-dir-<32-hex> that a SIGKILL would leave behind in the parent directory,
        // and verify a non-empty .install-dir-* is refused before testing clean empty-temp recovery.
        var parentDir = relDir.Contains('/', StringComparison.Ordinal)
            ? capturedStagingDir + "/" + relDir[..relDir.LastIndexOf('/')]
            : capturedStagingDir!;
        var leftTempDir = parentDir + "/.install-dir-0123456789abcdef0123456789abcdef";
        Directory.CreateDirectory(leftTempDir);
        var sentinelInsideTemp = leftTempDir + "/keep.txt";
        File.WriteAllText(sentinelInsideTemp, "non-empty-temp-dir-sentinel");
        var nonEmptyRefusal = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("orphaned release 1.1.0 could not be pruned", nonEmptyRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(sentinelInsideTemp));
        File.Delete(sentinelInsideTemp);

        // Now with the strictly-empty .install-dir-*, Repair reclaims .staging-<id> cleanly and Upgrade succeeds!
        Success(installer.Repair(new()));
        Assert.False(Directory.Exists(capturedStagingDir));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2 (R24-B1 competing directory): Place an independent competing directory right before RENAME_EXCL.
        // RENAME_EXCL MUST refuse with EEXIST, and both Repair and Upgrade MUST preserve the competing directory.
        string? competingDirPath = null;
        DirectoryIdentity? competingDirId = null;
        s.Files.BeforePublishReleaseDirectoryAction = (path, _) =>
        {
            if (competingDirPath is null &&
                path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                path.EndsWith("/" + relDir, StringComparison.Ordinal))
            {
                competingDirPath = path;
                Directory.CreateDirectory(path);
                File.SetUnixFileMode(path, (UnixFileMode)Modes.PublicDir);
                competingDirId = s.Files.ReadDirectoryIdentity(path);
            }
        };

        var collisionFailure = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforePublishReleaseDirectoryAction = null;
        Assert.NotNull(competingDirPath);
        Assert.NotNull(competingDirId);
        Assert.Contains("Refusing to reuse existing subdirectory", collisionFailure.Message, StringComparison.Ordinal);
        Assert.Equal(competingDirId, s.Files.ReadDirectoryIdentity(competingDirPath));

        var repairKeep = Assert.IsType<UnavailableError>(installer.Repair(new()).Error);
        Assert.Contains("orphaned release 1.1.0 could not be pruned", repairKeep.Message, StringComparison.Ordinal);
        Assert.Equal(competingDirId, s.Files.ReadDirectoryIdentity(competingDirPath));

        var upgradeKeep = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        Assert.Contains("Refusing to remove unexpected directory", upgradeKeep.Message, StringComparison.Ordinal);
        Assert.Equal(competingDirId, s.Files.ReadDirectoryIdentity(competingDirPath));

        // Removing the unowned competing directory allows Repair + Upgrade to converge cleanly.
        Directory.Delete(competingDirPath, recursive: true);
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        Success(installer.Upgrade(v110));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
    });

    [Fact]
    public void SameVersionRepairPostFlushPlistReplacementPreservesCompetingFile() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));

        // R24-B2: Replace ONLY the saved Root plist AFTER the temporary file is written and flushed,
        // right before Native.Rename inside PlaceFileInDirectory.
        var savedRootPlist = s.Release("1.0.0") + "/launchd/" + LaunchdJobRenderer.RootLabel + ".plist";
        const string competingContent = "post-flush-competing-root-plist-sentinel";
        var replacedPostFlush = false;
        FileIdentity? competingInode = null;
        var opsBefore = s.Files.Operations.Count;
        s.Files.BeforeReplacingRenameAction = path =>
        {
            if (!replacedPostFlush && path == savedRootPlist)
            {
                replacedPostFlush = true;
                File.Move(savedRootPlist, s.Layout.RootPrefix + "/moved-orig-root-plist");
                File.WriteAllText(savedRootPlist, competingContent);
                File.SetUnixFileMode(savedRootPlist, (UnixFileMode)Modes.PrivateFile);
                competingInode = FileInodeOf(savedRootPlist);
            }
        };

        var refusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        s.Files.BeforeReplacingRenameAction = null;
        Assert.True(replacedPostFlush);
        Assert.NotNull(competingInode);
        Assert.Contains("file identity changed", refusal.Message, StringComparison.Ordinal);
        Assert.Equal(competingInode, FileInodeOf(savedRootPlist));
        Assert.Equal(competingContent, File.ReadAllText(savedRootPlist));
        Assert.DoesNotContain(Directory.EnumerateFiles(s.Release("1.0.0") + "/launchd"),
            f => Path.GetFileName(f).StartsWith(".install-", StringComparison.Ordinal));
        var ops = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
    });

    [Fact]
    public void StagedLaunchdAndDashboardAncestorReplacementsAreRefusedUntouched() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: s.Layout.RootPrefix + "/src-1.0.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        var v110 = s.SignedSource(key, "1.1.0", sequence: 2, sourceDir: s.Layout.RootPrefix + "/src-1.1.0",
            includeDashboard: true, includeNestedDashboardAsset: true);
        Success(installer.Install(v100));

        // Part 1 (R24-B3 launchd/): Swap ONLY launchd/ beneath the unchanged staging root right before
        // PublishStagedReleaseExclusive. ServiceJobs.Prepare MUST compare against stagedDirs["launchd"],
        // refuse before placing any plist or stopping any service, and leave the replacement untouched.
        var swappedLaunchd = false;
        DirectoryIdentity? replacementLaunchdId = null;
        var opsBefore = s.Files.Operations.Count;
        s.Files.BeforePublishStagedRelease = (releasesDir, stagingName, _) =>
        {
            if (!swappedLaunchd)
            {
                swappedLaunchd = true;
                var launchdPath = releasesDir + "/" + stagingName + "/launchd";
                Directory.Move(launchdPath, s.Layout.RootPrefix + "/moved-staged-launchd");
                Directory.CreateDirectory(launchdPath);
                File.SetUnixFileMode(launchdPath, (UnixFileMode)Modes.PrivateDir);
                replacementLaunchdId = s.Files.ReadDirectoryIdentity(launchdPath);
            }
        };

        var launchdRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforePublishStagedRelease = null;
        Assert.True(swappedLaunchd);
        Assert.NotNull(replacementLaunchdId);
        Assert.Contains("does not match the recorded staging provenance", launchdRefusal.Message, StringComparison.Ordinal);
        var publishedLaunchd = s.Release("1.1.0") + "/launchd";
        Assert.True(Directory.Exists(publishedLaunchd));
        Assert.Equal(replacementLaunchdId, s.Files.ReadDirectoryIdentity(publishedLaunchd));
        Assert.Empty(Directory.EnumerateFileSystemEntries(publishedLaunchd));
        var ops1 = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops1, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops1, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));

        // Clean up the unowned replacement launchd/ and restore original so Repair clears 1.1.0 cleanly.
        Directory.Delete(publishedLaunchd, recursive: true);
        Directory.Move(s.Layout.RootPrefix + "/moved-staged-launchd", publishedLaunchd);
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());

        // Part 2 (R24-B3 dashboard/ ancestor): Swap ONLY dashboard/ beneath the unchanged staging root right
        // before EnsureReleaseDirectory creates nested dashboard/assets. EnsureReleaseDirectory MUST detect
        // the changed ancestor identity and leave the replacement dashboard/ completely empty.
        var swappedDashboard = false;
        string? replacementDashboardPath = null;
        DirectoryIdentity? replacementDashboardId = null;
        opsBefore = s.Files.Operations.Count;
        s.Files.BeforeEnsureReleaseDirectoryAction = path =>
        {
            if (!swappedDashboard &&
                path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                path.EndsWith("/dashboard/assets", StringComparison.Ordinal))
            {
                swappedDashboard = true;
                replacementDashboardPath = Path.GetDirectoryName(path)!;
                Directory.Move(replacementDashboardPath, s.Layout.RootPrefix + "/moved-staged-dashboard");
                Directory.CreateDirectory(replacementDashboardPath);
                File.SetUnixFileMode(replacementDashboardPath, (UnixFileMode)Modes.PublicDir);
                replacementDashboardId = s.Files.ReadDirectoryIdentity(replacementDashboardPath);
            }
        };

        var dashboardRefusal = Assert.IsType<UnavailableError>(installer.Upgrade(v110).Error);
        s.Files.BeforeEnsureReleaseDirectoryAction = null;
        Assert.True(swappedDashboard);
        Assert.NotNull(replacementDashboardPath);
        Assert.NotNull(replacementDashboardId);
        Assert.Contains("ancestor directory 'dashboard' identity does not match provenance", dashboardRefusal.Message, StringComparison.Ordinal);
        Assert.True(Directory.Exists(replacementDashboardPath));
        Assert.Equal(replacementDashboardId, s.Files.ReadDirectoryIdentity(replacementDashboardPath));
        Assert.Empty(Directory.EnumerateFileSystemEntries(replacementDashboardPath));
        var ops2 = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops2, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops2, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
    });

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void EngineReplacementBeforePublicationRefusesBeforeOfflineValidationAndServiceChanges(
        bool useAdminOverride,
        bool replaceWithNewInode) => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: s.Layout.RootPrefix + "/src-1.0.0");
        var v110 = s.SignedSource(key, "1.1.0", sequence: 2, sourceDir: s.Layout.RootPrefix + "/src-1.1.0");
        Success(installer.Install(v100));

        string targetEngineRelPath = "engine/mihomo";
        if (useAdminOverride)
        {
            var (overridePath, pin) = s.OverrideFile();
            Success(installer.EngineSetBinary(overridePath, pin));
            targetEngineRelPath = "engine/override-" + pin;
        }

        // R25-B1: Replace or overwrite ONLY the selected engine inside .staging-<id> at BeforePublishStagedRelease
        // while keeping the staging root, engine/ directory, and 0755 permissions intact.
        var tampered = false;
        var opsBefore = s.Files.Operations.Count;
        s.Files.BeforePublishStagedRelease = (releasesDir, stagingName, _) =>
        {
            if (!tampered)
            {
                tampered = true;
                var engineFile = releasesDir + "/" + stagingName + "/" + targetEngineRelPath;
                if (replaceWithNewInode)
                {
                    File.Move(engineFile, s.Layout.RootPrefix + "/moved-orig-engine");
                    File.WriteAllText(engineFile, "replaced-engine-payload-different-inode");
                }
                else
                {
                    // Truncate and overwrite in place to keep the exact same inode with tampered bytes.
                    using var stream = File.Open(engineFile, FileMode.Truncate, FileAccess.Write);
                    var badBytes = Encoding.UTF8.GetBytes("tampered-engine-payload-same-inode");
                    stream.Write(badBytes);
                }

                File.SetUnixFileMode(engineFile, (UnixFileMode)Modes.PublicDir);
            }
        };

        var result = installer.Upgrade(v110);
        s.Files.BeforePublishStagedRelease = null;
        Assert.True(tampered);
        Assert.True(result.IsFailure);
        var refusal = Assert.IsType<UnavailableError>(result.Error);
        if (replaceWithNewInode)
        {
            Assert.Contains("file identity does not match provenance", refusal.Message, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("Executable digest mismatch", refusal.Message, StringComparison.Ordinal);
        }

        var ops = s.Files.Operations.Skip(opsBefore).ToList();
        Assert.DoesNotContain(ops, op => op.StartsWith("VerifyEngineConfigOffline ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("UnloadServiceJob ", StringComparison.Ordinal));
        Assert.DoesNotContain(ops, op => op.StartsWith("LoadServiceJob ", StringComparison.Ordinal));
        s.AssertSelection("1.0.0", useAdminOverride ? EngineBinarySource.AdminOverride : EngineBinarySource.Bundled);
    });

    [Fact]
    public void NearMaxLengthDashboardTempDirectoryInterruptionRecoversCleanly() => Rehearse(s =>
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var installer = s.WithTrust(key);
        var v100 = s.SignedSource(key, "1.0.0", sequence: 1, sourceDir: s.Layout.RootPrefix + "/src-1.0.0");
        Success(installer.Install(v100));

        // Build a valid signed .zip containing a 4,067-character dashboard asset path (<= 4,096):
        // parent = 4,060 chars ("dashboard" + 17 x 224-char segments + 1 x 225-char segment),
        // intended leaf dir = parent + "/x" (4,062 chars), asset = parent + "/x/a.js" (4,067 chars).
        // A temporary directory ".install-dir-<32-hex>" inside that 4,060-char parent has reconstructed
        // relative length 4,106 (> 4,096) and MUST persist in quarantine inventory and recover cleanly.
        var parentSegments = new List<string> { "dashboard" };
        for (var i = 0; i < 17; i++)
        {
            parentSegments.Add($"p{i:D2}" + new string('a', 221));
        }

        parentSegments.Add("p17" + new string('b', 222));
        var longParentRel = string.Join('/', parentSegments);
        Assert.Equal(4060, longParentRel.Length);
        var leafDirRel = longParentRel + "/x";
        var longAssetRel = leafDirRel + "/a.js";
        Assert.Equal(4067, longAssetRel.Length);

        var zipPath = CreateSignedZipWithExtraDashboardAsset(s, key, "1.1.0", sequence: 2, longAssetRel, "console.log('long');");

        string? capturedStagingName = null;
        var abortCompensation = false;
        s.Files.BeforePublishReleaseDirectoryAction = (path, _) =>
        {
            if (capturedStagingName is null &&
                path.Contains("/releases/.staging-", StringComparison.Ordinal) &&
                path.EndsWith("/" + leafDirRel, StringComparison.Ordinal))
            {
                var relPrefix = s.Layout.ReleasesDir + "/";
                var tail = path[relPrefix.Length..];
                capturedStagingName = tail[..tail.IndexOf('/')];
                abortCompensation = true;
                throw new IOException("Simulated kill after journaling long leaf dir before RENAME_EXCL.");
            }
        };

        s.Files.BeforeReadFileAction = path =>
        {
            if (abortCompensation && path == s.Layout.StagingJournalPath)
            {
                abortCompensation = false;
                throw new IOException("Simulated kill skipping immediate compensation.");
            }
        };

        Assert.IsType<UnavailableError>(installer.Upgrade(new(SourcePath: zipPath)).Error);
        s.Files.BeforePublishReleaseDirectoryAction = null;
        s.Files.BeforeReadFileAction = null;
        Assert.NotNull(capturedStagingName);
        Assert.NotNull(s.Store.ReadStagingJournal());

        // Plant the empty 4,106-char relative temporary directory inside the 4,060-char parent via openat
        // (component-by-component, matching DarwinFiles so macOS's 1,024-byte single-call PATH_MAX is bypassed).
        const string tempDirName = ".install-dir-0123456789abcdef0123456789abcdef";
        CreateSubdirViaOpenAt(s.Layout.ReleasesDir, [capturedStagingName, .. parentSegments], tempDirName);

        // Repair MUST persist the quarantine inventory containing the 4,106-char temp directory leaf,
        // remove .staging-<id> cleanly, and delete staging-journal.json.
        Success(installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Empty(Directory.GetDirectories(s.Layout.ReleasesDir, ".staging-*"));
        Assert.Empty(Directory.GetDirectories(s.Layout.ReleasesDir, ".removing-*"));

        // Retry Upgrade with the same signed zip MUST succeed cleanly end-to-end.
        Success(installer.Upgrade(new(SourcePath: zipPath)));
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Uninstall uses openat-based DeleteDirectoryRecursive so the 4,067-char release tree removes cleanly
        // (whereas DirectoryInfo.Delete in Rehearse cleanup hits macOS's 1,024-byte single-path PATH_MAX).
        Success(installer.Uninstall(new()));
        Assert.False(Directory.Exists(s.Layout.BaseDir));

        // Journal validation still rejects an ordinary directory > 4,096 chars even when StagingName is set.
        var tooLongOrdinary = new List<RecordedDirectoryEntry> { new(-1, "dashboard", 1, 1) };
        var curParent = 0;
        ulong nextInode = 2;
        for (var i = 0; i < 17; i++)
        {
            tooLongOrdinary.Add(new(curParent, $"q{i:D2}" + new string('a', 221), 1, nextInode++));
            curParent = tooLongOrdinary.Count - 1;
        }

        tooLongOrdinary.Add(new(curParent, "q17" + new string('b', 222), 1, nextInode++));
        curParent = tooLongOrdinary.Count - 1;
        tooLongOrdinary.Add(new(curParent, new string('x', 40), 1, nextInode++)); // 4,060 + 1 + 40 = 4,101 > 4,096
        Assert.Throws<InvalidDataException>(() => new StagingJournal(
            1,
            "1.2.0",
            1,
            999,
            [],
            Clock.GetUtcNow(),
            StagingName: ".staging-0123456789abcdef0123456789abcdef",
            AllowedDirectories: tooLongOrdinary).Validate());

        static string CreateSignedZipWithExtraDashboardAsset(
            Sandbox sandbox,
            ECDsa signingKey,
            string version,
            long sequence,
            string extraAssetRelPath,
            string extraAssetText)
        {
            var engine = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
                ? MihomoReleaseCatalog.Arm64 : MihomoReleaseCatalog.X64;
            var rid = engine.RuntimeIdentifier;
            var payloadEntries = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var name in new[]
            {
                "bin/switchboard-installer",
                "bin/switchboard-root",
                "bin/switchboard-daemon",
                "bin/switchboard",
                "engine/mihomo",
            })
            {
                payloadEntries[name] = Encoding.UTF8.GetBytes($"Sandbox {name} {version}");
            }

            var htmlBytes = Encoding.UTF8.GetBytes("<!doctype html><html><body>SwitchBoard</body></html>");
            var extraBytes = Encoding.UTF8.GetBytes(extraAssetText);
            payloadEntries["dashboard/index.html"] = htmlBytes;
            payloadEntries[extraAssetRelPath] = extraBytes;

            string Sha(string name) => Convert.ToHexStringLower(SHA256.HashData(payloadEntries[name]));
            var dashboardAssets = new ReleaseAssetRecord[]
            {
                new("dashboard/index.html", htmlBytes.Length, Sha("dashboard/index.html")),
                new(extraAssetRelPath, extraBytes.Length, Sha(extraAssetRelPath)),
            };
            var parsedVersion = ReleaseVersion.Parse(version).Value;
            var artifact = new BundleArtifactRecord(
                rid,
                Sha("bin/switchboard-installer"),
                Sha("bin/switchboard-root"),
                Sha("bin/switchboard-daemon"),
                Sha("bin/switchboard"),
                engine.Version,
                engine.ArchiveSha256Hex,
                Sha("engine/mihomo"),
                payloadEntries["engine/mihomo"].Length,
                DashboardAssets: dashboardAssets);
            var doc = new BundleManifestDocument(
                2,
                version,
                parsedVersion.NaturalChannel,
                "1.0.0",
                Clock.GetUtcNow().AddHours(-1),
                artifact,
                ManifestSequence: sequence);
            var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(doc, ReleaseJsonContext.Default.BundleManifestDocument);
            var sigBytes = ReleaseSignatureVerifier.SignManifestForTooling(manifestBytes, "active", signingKey).Value;
            payloadEntries[BundleManifest.FileName] = manifestBytes;
            payloadEntries[BundleManifest.SignatureFileName] = sigBytes;

            var zipOut = sandbox.Layout.RootPrefix + $"/switchboard-{version}-{rid}-long-{Guid.NewGuid():N}.zip";
            using var stream = File.Create(zipOut);
            using var archive = new global::System.IO.Compression.ZipArchive(stream, global::System.IO.Compression.ZipArchiveMode.Create);
            foreach (var (rel, bytes) in payloadEntries.OrderBy(p => p.Key, StringComparer.Ordinal))
            {
                var entry = archive.CreateEntry(rel);
                using var entryStream = entry.Open();
                entryStream.Write(bytes);
            }

            return zipOut;
        }

        static void CreateSubdirViaOpenAt(string baseDir, IReadOnlyList<string> pathSegments, string leafName)
        {
            const int folderFlags = Native.CloseOnExec | Native.NonBlocking | Native.NoFollowAnywhere | Native.DirectoryOnly;
            var current = new Microsoft.Win32.SafeHandles.SafeFileHandle(Native.Open("/", folderFlags), true);
            Assert.False(current.IsInvalid);
            try
            {
                var physicalBase = baseDir.StartsWith("/var/", StringComparison.OrdinalIgnoreCase) ||
                    baseDir.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase)
                    ? "/private" + baseDir
                    : baseDir;
                foreach (var seg in physicalBase.Split('/', StringSplitOptions.RemoveEmptyEntries).Concat(pathSegments))
                {
                    var nextFd = Native.OpenAt((int)current.DangerousGetHandle(), seg, folderFlags);
                    Assert.True(nextFd >= 0, $"openat failed on segment length {seg.Length}");
                    current.Dispose();
                    current = new Microsoft.Win32.SafeHandles.SafeFileHandle(nextFd, true);
                }

                Assert.Equal(0, Native.MakeDirectory((int)current.DangerousGetHandle(), leafName, Modes.PrivateDir));
            }
            finally
            {
                current.Dispose();
            }
        }
    });

    [Fact]
    public void PromotedPendingProvenanceReconcilesPreviousPendingOverrideBeforeDirectSecondUpgrade() => Rehearse(s =>
    {
        // Part 1 (R17-B1): Authentic abandoned PendingOverride on A (1.0.0) -> Upgrade B (1.1.0) interrupted
        // after release-state.json commit before post-commit provenance write -> direct Upgrade C (1.2.0)
        // MUST promote PendingProvenance, reconcile A's PendingOverride, and retire 1.0.0 cleanly.
        Success(s.Installer.Install(new(Version: "1.0.0")));
        var (overridePath, pin) = s.OverrideFile();
        var overrideDest = s.Release("1.0.0") + "/engine/override-" + pin;
        s.Files.RejectConfiguration = true;
        s.Files.BeforeDeleteVerifiedReleaseFile = (_, rel) =>
        {
            if (rel == "engine/override-" + pin)
            {
                throw new IOException("Simulated crash after exclusive override publication.");
            }
        };
        Assert.IsType<UnavailableError>(s.Installer.EngineSetBinary(overridePath, pin).Error);
        s.Files.RejectConfiguration = false;
        s.Files.BeforeDeleteVerifiedReleaseFile = null;
        Assert.True(File.Exists(overrideDest));
        Assert.Equal(pin, s.Store.ReadReleaseProvenance()?.PendingOverride?.Sha256Hex);

        // Upgrade 1.1.0 commits release-state.json (Current=1.1.0, Previous=1.0.0) then fails post-commit provenance write.
        s.Files.FailNextProvenanceWriteAfterCommit = true;
        var postCommitWarning = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("Release 1.1.0 remains committed", postCommitWarning.Message, StringComparison.Ordinal);
        Assert.Equal("1.1.0", s.State.Current.Version);
        Assert.Equal("1.0.0", s.State.Previous?.Version);
        Assert.True(File.Exists(overrideDest));
        Assert.Equal(pin, s.Store.ReadStagingJournal()?.PendingProvenance?.PendingOverride?.Sha256Hex);

        // Plan must distinguish Repair (cleans up Previous PendingOverride after verification) from Upgrade
        // (cleans up Previous PendingOverride early during provenance reconciliation).
        var repairPlan = s.Installer.Plan(InstallOperation.Repair, new()).Value;
        Assert.Contains($"Clean up abandoned engine override {pin} in release 1.0.0 after verification.", repairPlan, StringComparison.Ordinal);
        var upgradePlan = s.Installer.Plan(InstallOperation.Upgrade, new(Version: "1.2.0")).Value;
        Assert.Contains($"Clean up abandoned engine override {pin} in release 1.0.0 during provenance reconciliation.", upgradePlan, StringComparison.Ordinal);

        // Direct second upgrade to 1.2.0 (without intervening repair) must reconcile 1.0.0's PendingOverride
        // during journal promotion and retire 1.0.0 cleanly.
        Success(s.Installer.Upgrade(new(Version: "1.2.0")));
        s.AssertSelection("1.2.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Null(s.Store.ReadStagingJournal());
        Assert.Null(s.Store.ReadReleaseProvenance()?.PendingOverride);

        // Part 2: Competing byte-identical file on A with a different inode across the exact same double-upgrade
        // promotion path MUST still survive retirement intact.
        var s2 = new Sandbox(s.Layout.RootPrefix + "/promoted-competing-override");
        Success(s2.Installer.Install(new(Version: "1.0.0")));
        var (path2, pin2) = s2.OverrideFile();
        var bytes2 = File.ReadAllBytes(path2);
        var dest2 = s2.Release("1.0.0") + "/engine/override-" + pin2;
        var failSecond2 = false;
        s2.Files.BeforePlaceFileAction = p =>
        {
            if (p == dest2)
            {
                File.WriteAllBytes(dest2, bytes2);
                File.SetUnixFileMode(dest2, (UnixFileMode)Modes.PublicDir);
                failSecond2 = true;
            }
            else if (failSecond2 && p == s2.Layout.ReleaseProvenancePath)
            {
                failSecond2 = false;
                s2.Files.BeforePlaceFileAction = p2 =>
                {
                    if (p2 == s2.Layout.ReleaseProvenancePath)
                    {
                        throw new IOException("Simulated crash clearing PendingOverride.");
                    }
                };
            }
        };
        Assert.IsType<UnavailableError>(s2.Installer.EngineSetBinary(path2, pin2).Error);
        s2.Files.BeforePlaceFileAction = null;
        var competingInode2 = FileInodeOf(dest2);

        s2.Files.FailNextProvenanceWriteAfterCommit = true;
        Assert.IsType<UnavailableError>(s2.Installer.Upgrade(new(Version: "1.1.0")).Error);

        var retireRefusal2 = Assert.IsType<UnavailableError>(s2.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", retireRefusal2.Message, StringComparison.Ordinal);
        Assert.Contains("1.0.0", retireRefusal2.Message, StringComparison.Ordinal);
        Assert.Equal(competingInode2, FileInodeOf(dest2));
        Assert.Equal(bytes2, File.ReadAllBytes(dest2));
    });

    [Fact]
    public void ResumedQuarantineRefusesPostQuarantineFileModeDriftAndPreservesFileIntact() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));
        s.SeedJournaledOrphan("1.1.0", includeDashboard: true);

        // Interrupt cleanup right after quarantine + pinned inventory persistence, before any file is unlinked.
        var quarantinedDir = "";
        s.Files.BeforeQuarantinedRemoval = qPath =>
        {
            quarantinedDir = qPath;
            throw new IOException("Simulated crash after quarantine and pinned inventory persistence.");
        };
        Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        s.Files.BeforeQuarantinedRemoval = null;
        Assert.True(Directory.Exists(quarantinedDir));

        // Change bin/switchboard-root mode from 0755 to 0644 (keeping identical inode, size, and bytes).
        var rootBin = quarantinedDir + "/bin/switchboard-root";
        var originalInode = FileInodeOf(rootBin);
        var originalBytes = File.ReadAllBytes(rootBin);
        File.SetUnixFileMode(rootBin, (UnixFileMode)Modes.PublicFile);

        // Resumed quarantine MUST refuse deletion and preserve the mode-drifted executable intact.
        var modeRefusal = Assert.IsType<UnavailableError>(s.Installer.Repair(new()).Error);
        Assert.Contains("Release 1.0.0 remains committed", modeRefusal.Message, StringComparison.Ordinal);
        Assert.True(File.Exists(rootBin));
        Assert.Equal(originalInode, FileInodeOf(rootBin));
        Assert.Equal(originalBytes, File.ReadAllBytes(rootBin));
        Assert.Equal((UnixFileMode)Modes.PublicFile, File.GetUnixFileMode(rootBin));

        // Restoring 0755 allows resumed quarantine to finish cleanly.
        File.SetUnixFileMode(rootBin, (UnixFileMode)Modes.PublicDir);
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(quarantinedDir));
        Assert.Null(s.Store.ReadStagingJournal());
    });

    [Fact]
    public void WorstCaseDeepDashboardJournalRoundTripsAndOversizedStateRefusesBeforePlacement() => Rehearse(s =>
    {
        s.Install();

        // Construct the exact R7-B3 worst-case admissible dashboard inventory using parent-indexed directories:
        // dashboard/index.html + 255 assets with distinct 240-char first dirs, 240-char second dirs,
        // 58 two-char dirs, and a.js (61 slashes, 670-char paths, 15,304 directories + 256 files).
        var digest = new string('a', 64);
        var allowed = new List<RecordedAllowedFile>
        {
            new("bin/switchboard", digest),
            new("bin/switchboard-daemon", digest),
            new("bin/switchboard-installer", digest),
            new("bin/switchboard-root", digest),
            new("dashboard/index.html", digest),
            new("engine/mihomo", digest),
            new("launchd/com.switchboard.daemon.plist", digest),
            new("launchd/com.switchboard.root.plist", digest),
        };
        var dirs = new List<RecordedDirectoryEntry>
        {
            new(-1, "bin", 1, 1),
            new(-1, "engine", 1, 2),
            new(-1, "launchd", 1, 3),
            new(-1, "dashboard", 1, 4),
        };
        var files = new List<RecordedFileEntry>
        {
            new("dashboard/index.html", 1, 10, 128, digest),
        };
        ulong inode = 100;
        var secondSegment = new string('b', 240);
        for (var i = 0; i < 255; i++)
        {
            var firstSegment = $"d{i:D3}" + new string('a', 236);
            var parentIndex = dirs.Count;
            dirs.Add(new(3, firstSegment, 1, inode++));
            var secondIndex = dirs.Count;
            dirs.Add(new(parentIndex, secondSegment, 1, inode++));
            var currentParent = secondIndex;
            var pathBuilder = new StringBuilder("dashboard/").Append(firstSegment).Append('/').Append(secondSegment);
            for (var depth = 0; depth < 58; depth++)
            {
                var nextIndex = dirs.Count;
                dirs.Add(new(currentParent, "xy", 1, inode++));
                currentParent = nextIndex;
                pathBuilder.Append("/xy");
            }

            var filePath = pathBuilder.Append("/a.js").ToString();
            Assert.Equal(61, filePath.Count(c => c == '/'));
            allowed.Add(new(filePath, digest));
            files.Add(new(filePath, 1, inode++, 64, digest));
        }

        Assert.Equal(15_304, dirs.Count);
        var journal = new StagingJournal(
            1,
            "1.1.0",
            1,
            99,
            allowed,
            Clock.GetUtcNow(),
            QuarantineName: ".removing-0123456789abcdef0123456789abcdef",
            ValidatedDirectories: dirs,
            ValidatedFiles: files);
        s.Store.WriteStagingJournal(journal);
        var serializedBytes = File.ReadAllBytes(s.Layout.StagingJournalPath);
        Assert.True(serializedBytes.Length < 3 * 1024 * 1024,
            $"Expected compact parent-indexed worst-case journal under 3 MiB, got {serializedBytes.Length} bytes.");
        var roundTripped = Assert.IsType<StagingJournal>(s.Store.ReadStagingJournal());
        Assert.Equal(15_304, roundTripped.ValidatedDirectories?.Count);

        // Also exercise the real end-to-end QuarantineAndDeleteRecordedRelease path with long leading components.
        s.Store.DeleteStagingJournal();
        var deepDir = s.Release("1.2.0");
        var deepRootId = s.Files.CreateDirectoryExclusive(deepDir, Modes.PublicDir, InstallerLayout.RootUser, InstallerLayout.WheelGroup);
        s.PopulateUnjournaledReleaseDir("1.2.0", includeDashboard: false);
        var deepAllowed = new List<RecordedAllowedFile>
        {
            new("bin/switchboard", Hash(deepDir + "/bin/switchboard")),
            new("bin/switchboard-daemon", Hash(deepDir + "/bin/switchboard-daemon")),
            new("bin/switchboard-installer", Hash(deepDir + "/bin/switchboard-installer")),
            new("bin/switchboard-root", Hash(deepDir + "/bin/switchboard-root")),
            new("engine/mihomo", Hash(deepDir + "/engine/mihomo")),
            new("launchd/com.switchboard.root.plist", Hash(deepDir + "/launchd/com.switchboard.root.plist")),
        };
        Directory.CreateDirectory(deepDir + "/dashboard");
        File.WriteAllText(deepDir + "/dashboard/index.html", "<!doctype html>");
        deepAllowed.Add(new("dashboard/index.html", Hash(deepDir + "/dashboard/index.html")));
        var longPrefix = new string('p', 120);
        for (var i = 0; i < 8; i++)
        {
            var relDir = $"dashboard/{longPrefix}{i:D2}/l1/l2/l3/l4/l5/l6/l7/l8";
            Directory.CreateDirectory(deepDir + "/" + relDir);
            var relFile = relDir + "/a.js";
            File.WriteAllText(deepDir + "/" + relFile, $"console.log({i});");
            deepAllowed.Add(new(relFile, Hash(deepDir + "/" + relFile)));
        }

        s.Store.WriteStagingJournal(new(1, "1.2.0", deepRootId.Device, deepRootId.Inode, deepAllowed, Clock.GetUtcNow()));
        Success(s.Installer.Repair(new()));
        Assert.False(Directory.Exists(deepDir));
        Assert.Null(s.Store.ReadStagingJournal());

        // Oversized directory segment names are rejected by validation before placement.
        s.Store.WriteStagingJournal(journal);
        var existingJournalBytes = File.ReadAllBytes(s.Layout.StagingJournalPath);
        var invalidSegment = journal with
        {
            ValidatedDirectories = [new(-1, "dashboard", 1, 1), new(0, new string('z', 256), 1, 2)],
        };
        var opsBeforeInvalid = s.Files.Operations.Count;
        Assert.Throws<InvalidDataException>(() => s.Store.WriteStagingJournal(invalidSegment));
        Assert.Equal(opsBeforeInvalid, s.Files.Operations.Count);
        Assert.Equal(existingJournalBytes, File.ReadAllBytes(s.Layout.StagingJournalPath));

        // An oversized serialized state document exceeding MaxStateBytes (256 KiB) must fail BEFORE
        // PlaceFileAtomically, leaving the existing readable release-state.json completely untouched.
        var existingStateBytes = File.ReadAllBytes(s.Layout.ReleaseStatePath);
        var largeAssets = new List<ReleaseAssetRecord>(256)
        {
            new("dashboard/index.html", 128, digest),
        };
        var longDir = new string('q', 180);
        for (var i = 0; i < 255; i++)
        {
            largeAssets.Add(new($"dashboard/{longDir}/{longDir}/{longDir}/a{i:D3}.js", 64, digest));
        }

        var oversizedState = s.State with
        {
            Current = s.State.Current with { Artifact = s.State.Current.Artifact with { DashboardAssets = largeAssets } },
            Previous = s.State.Current with
            {
                Version = "0.9.0",
                Artifact = s.State.Current.Artifact with { DashboardAssets = largeAssets },
            },
        };
        var opsBeforeOversized = s.Files.Operations.Count;
        Assert.Throws<IOException>(() => s.Store.WriteReleaseState(oversizedState));
        Assert.Equal(opsBeforeOversized, s.Files.Operations.Count);
        Assert.Equal(existingStateBytes, File.ReadAllBytes(s.Layout.ReleaseStatePath));
    });

    [Fact]
    public void PostCommitStateAndJournalErrorsReportCommittedRelease() => Rehearse(s =>
    {
        Success(s.Installer.Install(new(Version: "1.0.0")));

        // Failing DeleteStagingJournal() right after commit must still report that 1.1.0 remains committed.
        s.Files.FailNextStagingJournalDelete = true;
        var journalDeleteError = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.1.0")).Error);
        Assert.Contains("Release 1.1.0 remains committed", journalDeleteError.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit staging journal cleanup failed", journalDeleteError.Message, StringComparison.Ordinal);
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);
        Assert.Equal("1.1.0", s.Store.ReadStagingJournal()?.Version);

        // Repair clears the stale journal for active release 1.1.0 cleanly without touching 1.1.0.
        Success(s.Installer.Repair(new()));
        Assert.Null(s.Store.ReadStagingJournal());
        s.AssertSelection("1.1.0", EngineBinarySource.Bundled);

        // Malformed release-state.json readback during post-commit pruning also reports that 1.2.0 remains committed.
        s.Files.CorruptReleaseStateAfterPostCommitJournalWrite = true;
        var failure = Assert.IsType<UnavailableError>(s.Installer.Upgrade(new(Version: "1.2.0")).Error);
        Assert.Contains("Release 1.2.0 remains committed", failure.Message, StringComparison.Ordinal);
        Assert.Contains("post-commit release cleanup failed", failure.Message, StringComparison.Ordinal);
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
        s.SeedJournaledOrphan("1.0.0");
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
    public void OverlappingSourcesIncludingFirmlinksAreRefusedAndSurviveLaterRepairAndUpgrades() => Rehearse(s =>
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

        // Subsequent repair and separate-source upgrades never touch unrecorded administrator inputs
        // while still pruning genuine recorded older releases.
        Success(installer.Repair(new()));
        Assert.Equal(manifestBefore, File.ReadAllBytes(unpackedAtTarget + "/" + BundleManifest.FileName));
        Assert.Equal(rootBinBefore, File.ReadAllBytes(unpackedAtTarget + "/bin/switchboard-root"));
        Assert.Equal(nestedZipBytes, File.ReadAllBytes(nestedZip));

        Success(installer.Upgrade(new(SourcePath: zipPath)));
        Success(installer.Upgrade(s.SignedSource(key, "1.3.0", 10)));
        s.AssertSelection("1.3.0", EngineBinarySource.Bundled);
        Assert.False(Directory.Exists(s.Release("1.0.0")));
        Assert.Equal(manifestBefore, File.ReadAllBytes(unpackedAtTarget + "/" + BundleManifest.FileName));
        Assert.Equal(rootBinBefore, File.ReadAllBytes(unpackedAtTarget + "/bin/switchboard-root"));
        Assert.Equal(nestedZipBytes, File.ReadAllBytes(nestedZip));
    });

    [Fact]
    public void InterruptedUninstallResumesWithoutUnsealOnlyWhenRootAbsenceIsConfirmed() => Rehearse(s =>
    {
        s.Install();
        var layout = s.Layout;

        // First uninstall unseals and accepts Root bootout, then fails observation before deleting plists.
        s.Files.FailUnloadAfterBootoutForLabel = LaunchdJobRenderer.RootLabel;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(File.Exists(layout.RootPlistPath));
        Assert.True(File.Exists(layout.StateDir + "/uninstall-unsealed"));
        Assert.Equal(ServiceJobPresence.Absent, s.Files.CheckServiceJobPresence(LaunchdJobRenderer.RootLabel));

        // Root is now stopped so local.sock unseal would fail.
        s.Files.FailUnloadAfterBootoutForLabel = null;
        s.Files.FailUnseal = true;

        // Indeterminate launchd presence must fail closed.
        s.Files.PresenceOverrides[LaunchdJobRenderer.RootLabel] = ServiceJobPresence.Indeterminate;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(Directory.Exists(layout.BaseDir));

        // Still-loaded Root must still require live unseal.
        s.Files.PresenceOverrides[LaunchdJobRenderer.RootLabel] = ServiceJobPresence.Loaded;
        Assert.IsType<UnavailableError>(s.Installer.Uninstall(new()).Error);
        Assert.True(Directory.Exists(layout.BaseDir));

        // Confirmed absence with a remaining system proxy journal or corrupt receipt must fail closed.
        s.Files.PresenceOverrides.Clear();
        File.WriteAllText(layout.SystemProxyJournalPath, "{}");
        Assert.IsType<ValidationFailedError>(s.Installer.Uninstall(new()).Error);
        File.Delete(layout.SystemProxyJournalPath);

        File.WriteAllText(layout.StateDir + "/uninstall-unsealed", "corrupt!");
        Assert.IsType<ValidationFailedError>(s.Installer.Uninstall(new()).Error);
        File.WriteAllText(layout.StateDir + "/uninstall-unsealed", "unsealed");

        // Confirmed Root absence + valid receipt + absent proxy journal completes uninstall cleanly.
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
            s.SeedJournaledOrphan("1.1.5", includeDashboard: true);
            Success(s.Installer.Repair(new()));
            Assert.False(Directory.Exists(s.Release("1.1.5")));
            Assert.Null(s.Store.ReadStagingJournal());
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

    private static FileIdentity FileInodeOf(string path)
    {
        Assert.Equal(0, Native.LinkStatus(path, out var status));
        return new(status.Device, status.Inode);
    }

    private static string OverwriteSameSizeInPlace(string path, char fill)
    {
        var originalLength = (int)new FileInfo(path).Length;
        var replacement = new string(fill, originalLength);
        using var stream = File.Open(path, FileMode.Open, FileAccess.Write);
        stream.Write(Encoding.UTF8.GetBytes(replacement));
        return replacement;
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, file);
            var target = Path.Combine(destination, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target);
        }
    }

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

        internal string? SeedJournaledOrphan(
            string version,
            bool includeTempFile = false,
            bool includeDashboard = false)
        {
            var dir = Release(version);
            Directory.CreateDirectory(Layout.ReleasesDir);
            var rootId = Files.CreateDirectoryExclusive(dir, Modes.PublicDir, InstallerLayout.RootUser, InstallerLayout.WheelGroup);
            var tempFile = PopulateUnjournaledReleaseDir(version, includeTempFile, includeDashboard);
            var allowed = new List<RecordedAllowedFile>
            {
                new("bin/switchboard", Hash(dir + "/bin/switchboard")),
                new("bin/switchboard-daemon", Hash(dir + "/bin/switchboard-daemon")),
                new("bin/switchboard-installer", Hash(dir + "/bin/switchboard-installer")),
                new("bin/switchboard-root", Hash(dir + "/bin/switchboard-root")),
                new("engine/mihomo", Hash(dir + "/engine/mihomo")),
                new("launchd/com.switchboard.root.plist", Hash(dir + "/launchd/com.switchboard.root.plist")),
            };
            if (includeDashboard)
            {
                allowed.Add(new("dashboard/assets/app.js", Hash(dir + "/dashboard/assets/app.js")));
                allowed.Add(new("dashboard/index.html", Hash(dir + "/dashboard/index.html")));
            }

            Directory.CreateDirectory(Layout.StateDir);
            Store.WriteStagingJournal(new(1, version, rootId.Device, rootId.Inode, allowed, Clock.GetUtcNow()));
            return tempFile;
        }

        internal string? PopulateUnjournaledReleaseDir(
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

            if (!includeTempFile)
            {
                return null;
            }

            var tempFile = dir + "/bin/.install-0123456789abcdef0123456789abcdef";
            File.WriteAllText(tempFile, "partial");
            File.SetUnixFileMode(tempFile, (UnixFileMode)Modes.PrivateFile);
            return tempFile;
        }
        internal string SavedJob(string version, string path) => Release(version) + "/launchd/" + Path.GetFileName(path);

        internal void Install() => Success(Installer.Install(new(Version: "1.0.0")));

        internal InstallerOrchestrator WithTrust(ECDsa key) =>
            new(Files, Clock, PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value);

        internal InstallerOptions SignedSource(ECDsa key, string version, long? sequence,
            bool machO = false, string? sourceDir = null, string? oldestUpgradable = null,
            bool includeDashboard = false, bool includeNestedDashboardAsset = false)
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
                Write("bin/switchboard"), engine.Version, engine.ArchiveSha256Hex, enginePin,
                new FileInfo(source + "/engine/mihomo").Length, DashboardAssets: dashboardAssets);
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
            // Both releases normally render the same paths. Distinguish a restore from regeneration
            // by simulating an installed release whose own installer placed and recorded release-specific plists.
            var jobs = new Dictionary<string, byte[]>();
            foreach (var path in new[] { Layout.RootPlistPath, Layout.DaemonPlistPath })
            {
                var bytes = Encoding.UTF8.GetBytes(File.ReadAllText(path) + "<!-- previous release -->\n");
                File.WriteAllBytes(path, bytes);
                File.WriteAllBytes(SavedJob(State.Current.Version, path), bytes);
                jobs.Add(path, bytes);
            }

            if (Store.ReadReleaseProvenance() is { } provenance &&
                string.Equals(provenance.Current.Version, State.Current.Version, StringComparison.Ordinal))
            {
                Store.WriteReleaseProvenance(provenance with
                {
                    Current = provenance.Current with
                    {
                        RootPlistSha256Hex = Hash(Layout.RootPlistPath),
                        DaemonPlistSha256Hex = Hash(Layout.DaemonPlistPath),
                    },
                });
            }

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
        internal bool FailLoadServiceJobBeforeRegistration { get; set; }
        internal bool FailUnseal { get; set; }
        internal string? FailUnloadAfterBootoutForLabel { get; set; }
        internal bool RejectConfiguration { get; set; }
        internal bool FailNextStagingJournalWrite { get; set; }
        internal bool FailNextStagingJournalDelete { get; set; }
        internal bool FailNextProvenanceWriteAfterCommit { get; set; }
        internal bool FailNextReleaseStateReadbackAndCompensation { get; set; }
        internal bool CorruptReleaseStateAfterPostCommitJournalWrite { get; set; }
        internal Action<string>? BeforeCreateDirectoryExclusive { get; set; }
        internal Action<string>? BeforeEnsureReleaseDirectoryAction { get; set; }
        internal Action<string, string>? BeforePublishReleaseDirectoryAction { get; set; }
        internal Action<string, string, string>? BeforePublishStagedRelease { get; set; }
        internal Action<string>? BeforeReadFileAction { get; set; }
        internal Action<string>? BeforePlaceFileAction { get; set; }
        internal Action<string>? BeforeReplacingRenameAction { get; set; }
        internal Action<string>? BeforeRepairPermissionsAction { get; set; }
        internal Action<string, string>? BeforeDeleteVerifiedReleaseFile { get; set; }
        internal Action<string>? BeforeUnloadServiceJob { get; set; }
        internal Action<string>? BeforeQuarantinedRemoval { get; set; }
        internal Action<string, string, bool>? AfterValidateBeforeUnlink { get; set; }
        internal Dictionary<string, ServiceJobPresence> PresenceOverrides { get; } = new(StringComparer.Ordinal);
        internal List<string> CheckedReleases { get; } = [];
        private bool _sawCommittedReleaseStateWrite;

        protected override void OnBeforeCreateDirectoryExclusive(string path) =>
            BeforeCreateDirectoryExclusive?.Invoke(path);

        protected override void OnBeforeEnsureReleaseDirectory(string path) =>
            BeforeEnsureReleaseDirectoryAction?.Invoke(path);

        protected override void OnBeforePublishReleaseDirectory(string path, string tempDirectoryPath) =>
            BeforePublishReleaseDirectoryAction?.Invoke(path, tempDirectoryPath);

        protected override void OnBeforePublishStagedRelease(string releasesDirectory, string stagingName, string versionName) =>
            BeforePublishStagedRelease?.Invoke(releasesDirectory, stagingName, versionName);

        protected override void OnBeforeReadFile(string path)
        {
            BeforeReadFileAction?.Invoke(path);
            if (FailNextReleaseStateReadbackAndCompensation && _sawCommittedReleaseStateWrite &&
                path.EndsWith("/state/release-state.json", StringComparison.Ordinal))
            {
                FailNextReleaseStateReadbackAndCompensation = false;
                _sawCommittedReleaseStateWrite = false;
                FailLoadServiceJob = true;
                throw new IOException("Simulated I/O error reading back release-state.json after rename.");
            }
        }

        protected override void OnBeforeQuarantinedRemoval(string quarantinedPath) =>
            BeforeQuarantinedRemoval?.Invoke(quarantinedPath);

        protected override void OnAfterValidateBeforeUnlink(string quarantinedPath, string relativePath, bool isDirectory) =>
            AfterValidateBeforeUnlink?.Invoke(quarantinedPath, relativePath, isDirectory);

        protected override void OnBeforeRepairPermissions(string path) =>
            BeforeRepairPermissionsAction?.Invoke(path);

        protected override void OnBeforeReplacingRename(string path) =>
            BeforeReplacingRenameAction?.Invoke(path);

        protected override void OnBeforePlaceFile(string path)
        {
            BeforePlaceFileAction?.Invoke(path);
            if (FailNextStagingJournalWrite && path.EndsWith("/state/staging-journal.json", StringComparison.Ordinal))
            {
                FailNextStagingJournalWrite = false;
                throw new IOException("Simulated disk-full failure writing initial staging journal.");
            }

            if (FailNextProvenanceWriteAfterCommit && _sawCommittedReleaseStateWrite &&
                path.EndsWith("/state/release-provenance.json", StringComparison.Ordinal))
            {
                FailNextProvenanceWriteAfterCommit = false;
                _sawCommittedReleaseStateWrite = false;
                throw new IOException("Simulated crash immediately after release-state.json commit.");
            }
        }

        protected override void OnBeforeDeleteFile(string path)
        {
            if (FailNextStagingJournalDelete && path.EndsWith("/state/staging-journal.json", StringComparison.Ordinal))
            {
                FailNextStagingJournalDelete = false;
                throw new IOException("Simulated staging journal unlink failure after commit.");
            }
        }

        protected override void OnBeforeDeleteVerifiedReleaseFile(string versionName, string relativePath) =>
            BeforeDeleteVerifiedReleaseFile?.Invoke(versionName, relativePath);

        protected override void Record(string operation)
        {
            base.Record(operation);
            if (!CorruptReleaseStateAfterPostCommitJournalWrite &&
                !FailNextProvenanceWriteAfterCommit &&
                !FailNextReleaseStateReadbackAndCompensation)
            {
                return;
            }

            if (operation.StartsWith("PlaceFileAtomically ", StringComparison.Ordinal) &&
                operation.EndsWith("/state/release-state.json", StringComparison.Ordinal))
            {
                _sawCommittedReleaseStateWrite = true;
                return;
            }

            if (CorruptReleaseStateAfterPostCommitJournalWrite &&
                _sawCommittedReleaseStateWrite &&
                operation.StartsWith("PlaceFileAtomically ", StringComparison.Ordinal) &&
                operation.EndsWith("/state/staging-journal.json", StringComparison.Ordinal))
            {
                CorruptReleaseStateAfterPostCommitJournalWrite = false;
                _sawCommittedReleaseStateWrite = false;
                File.WriteAllText(new InstallerLayout(RootPrefix).ReleaseStatePath, "{corrupt-json");
            }
        }

        public override void LoadServiceJob(string plistPath)
        {
            if (FailLoadServiceJobBeforeRegistration)
            {
                throw new IOException("launchctl bootstrap system/com.switchboard.root failed with exit code 5.");
            }

            base.LoadServiceJob(plistPath);
            if (FailLoadServiceJob)
            {
                throw new IOException("launchctl bootstrap system/com.switchboard.root failed with exit code 5.");
            }
        }

        public override void UnloadServiceJob(string label, string plistPath)
        {
            BeforeUnloadServiceJob?.Invoke(label);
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
            // Switch to live trust orchestration after sandbox release verification so InstallScopedSystemTrust and rollback run.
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
