using System.ComponentModel;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Installer.Fsm;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;
using static SwitchBoard.Installer.Layout.InstallerLayout;
using static SwitchBoard.Installer.Operations.InstallerStateStore;

namespace SwitchBoard.Installer.Operations;

// SECURITY INVARIANT: INV-INSTALLER-ISOLATED. All effects are confined to the short-lived installer.
public sealed class InstallerOrchestrator
{
    private readonly ISystem _system;
    private readonly TimeProvider _clock;
    private readonly InstallerLayout _layout;
    private readonly InstallerStateStore _store;
    private readonly ReleaseStaging _staging;
    private readonly ServiceJobs _jobs;
    private readonly InstallerTls _tls;
    private long _sequence;

    public InstallerOrchestrator(ISystem system, TimeProvider clock, ReleaseTrustRing? trustRing = null)
    {
        _system = system;
        _clock = clock;
        _layout = new(system.RootPrefix);
        _store = new(system, _layout);
        _staging = new(system, _layout, clock, trustRing);
        _jobs = new(system, _layout, _staging);
        _tls = new(system, _layout, _store, clock);
    }

    private string LegacyStagingJournalPath => _layout.StateDir + "/staging-journal.json";
    private string LegacyReleaseProvenancePath => _layout.StateDir + "/release-provenance.json";
    private string UnsealReceipt => _layout.StateDir + "/uninstall-unsealed";
    private static readonly ReleaseVersion LaunchdDigestsMinVersion = Require(ReleaseVersion.Parse("1.0.0-alpha.13"));

    public Result<string> Plan(InstallOperation operation, InstallerOptions options) => Attempt(() =>
    {
        if (!Enum.IsDefined(operation))
        {
            throw new InstallerFailure(new InvalidValueError("Unknown installation operation."));
        }

        var steps = InstallReconcileFsm.PlannedStepsFor(operation);
        var lines = steps.Select((step, index) => $"{index + 1}. {step}").ToList();
        if (_system.IsSandbox)
        {
            lines.Add("Sandbox rehearsal. Service, account and trust operations are simulated.");
        }

        if (operation == InstallOperation.Upgrade)
        {
            if (_store.ReadEngineBinaryState() is { Source: EngineBinarySource.AdminOverride } engine)
            {
                lines.Add(options.ResetEngineBinary
                    ? "Warning: --reset-engine-binary replaces AdminOverride with the bundled engine."
                    : $"Warning: preserve AdminOverride {engine.PinnedSha256Hex} and verify its compatibility before cutover.");
            }

            if (_store.ReadReleaseState() is { } state)
            {
                if (state.Previous is { } old)
                {
                    if (old.ParsedVersion().CompareTo(state.Current.ParsedVersion()) <= 0 ||
                        options.Version is null ||
                        !string.Equals(old.Version, options.Version, StringComparison.Ordinal))
                    {
                        lines.Add($"Prune {old.Version} after successful verification.");
                    }
                }

                AddCleanupPlanLines(lines, state.Current, state.Previous, isRepair: false);
            }
        }
        else if (operation == InstallOperation.Repair && _store.ReadReleaseState() is { } repairState)
        {
            AddCleanupPlanLines(lines, repairState.Current, repairState.Previous, isRepair: true);
        }
        else if (operation == InstallOperation.Install && _store.ReadReleaseState() is null)
        {
            AddCleanupPlanLines(lines, current: null, previous: null, isRepair: false);
        }

        if (operation == InstallOperation.Uninstall)
        {
            lines.Add($"Remove {_layout.BaseDir} including installation data. {Preserved}");
        }
        else if (operation != InstallOperation.Rollback)
        {
            lines.Add(options.TrustSystemCa
                ? "Scope System TLS trust to ssl switchboard.localhost (--trust-system-ca)."
                : "Skip System Keychain trust (headless default; desktop users run 'switchboard trust-ca').");
        }

        return string.Join(Environment.NewLine, lines);
    });

    public const string Preserved = "Preserve service accounts, operator membership and shared system directories.";

    public UnitResult Install(InstallerOptions options) => Execute(InstallOperation.Install, options);
    public UnitResult Upgrade(InstallerOptions options) => Execute(InstallOperation.Upgrade, options);
    public UnitResult Repair(InstallerOptions options) => Execute(InstallOperation.Repair, options);
    public UnitResult Rollback(InstallerOptions options) => Execute(InstallOperation.Rollback, options);
    public UnitResult Uninstall(InstallerOptions options) => Execute(InstallOperation.Uninstall, options);

    internal static UpdatePolicy DefaultPolicyFor(bool isSandbox, DateTimeOffset atUtc,
        ReleaseChannel channel = ReleaseChannel.Stable) =>
        Require(UpdatePolicy.Create(channel, UpdateMode.DownloadAndNotify, atUtc,
            isSandbox ? null : PinnedReleaseTrust.DefaultFeedBaseUrl));

    private UnitResult Execute(InstallOperation operation, InstallerOptions options) => Mutate(() =>
    {
        var before = _store.ReadReleaseState();
        if (operation == InstallOperation.Install && before is not null)
        {
            throw new InstallerFailure(new ConflictError("Already installed. Use upgrade or repair."));
        }

        if (operation == InstallOperation.Install)
        {
            EnsureCleanFreshInstall();
        }

        if (operation != InstallOperation.Install && before is null)
        {
            throw new InstallerFailure(new NotFoundError("No installed release was recorded."));
        }

        if (before is not null && operation != InstallOperation.Uninstall && _system.Exists(UnsealReceipt))
        {
            throw new InstallerFailure(new ConflictError("Finish the interrupted uninstall before changing releases."));
        }

        if (before is not null && operation != InstallOperation.Repair && operation != InstallOperation.Uninstall)
        {
            CheckSelection(before);
        }

        var policy = operation is InstallOperation.Uninstall or InstallOperation.Rollback
            ? UpdatePolicy.CreateDefault(_clock.GetUtcNow())
            : operation == InstallOperation.Install
                ? DefaultPolicyFor(_system.IsSandbox, _clock.GetUtcNow())
                : _store.ReadUpdatePolicy() ?? (operation == InstallOperation.Repair
                    ? DefaultPolicyFor(_system.IsSandbox, _clock.GetUtcNow(), before!.Current.ParsedVersion().NaturalChannel)
                    : throw new InvalidDataException("Missing update policy."));

        // Validate the whole list before granting any memberships, which survive failed installations.
        var operatorNames = operation == InstallOperation.Install && options.OperatorUsers is { Count: > 0 } operators
            ? operators.Where(user => user != RootUser).Distinct(StringComparer.Ordinal).Select(OperatorName).ToArray()
            : [];
        var id = Interlocked.Increment(ref _sequence);
        var initial = _clock.GetTimestamp();
        var state = InstallState.Initial(operation, _system.IsSandbox, id);
        var externalSource = operation is InstallOperation.Install or InstallOperation.Upgrade
            ? _staging.ExternalSourcePath(options)
            : null;
        var beforeDigests = before is not null && operation != InstallOperation.Uninstall
            ? _store.ReadLaunchdDigests()
            : null;
        var target = before?.Current;
        long? verifiedSequence = null;
        IReleasePackageReader? verifiedPackage = null;
        string? stagingName = null;
        var publishedNewTarget = false;
        var reusingRetained = false;
        string? targetRootPlistSha = null;
        string? targetDaemonPlistSha = null;
        string? priorRootPlistSha = null;
        string? priorDaemonPlistSha = null;
        string? restoreRootPlistSha = null;
        string? restoreDaemonPlistSha = null;
        var cutover = false;
        var newTrust = false;
        var committed = false;
        ReleaseState? committedState = null;

        Advance(new InspectionDone(operation.ToString()));
        Advance(new PlanApproved());
        try
        {
            while (state.CurrentStep is { } step)
            {
                RunStep(step);
                Advance(new InstallStepSucceeded(step));
            }

            if (operation == InstallOperation.Uninstall)
            {
                if (_system.Exists(_layout.BaseDir))
                {
                    throw new IOException("The installation directory remains.");
                }
            }
            else
            {
                try
                {
                    var verifiedState = _store.ReadReleaseState() ?? throw new InvalidDataException();
                    CheckSelection(verifiedState);
                }
                catch (Exception ex) when (committed && committedState is not null && Expected(ex))
                {
                    throw new IOException(
                        $"SwitchBoard {committedState.Current.Version} is active and committed, but post-commit verification failed.", ex);
                }
            }

            Advance(new InstallVerificationSucceeded());
        }
        catch (Exception e) when (Expected(e))
        {
            var error = Translate(e);
            Advance(state.CurrentStep is { } failed ? new InstallStepFailed(failed, error.Message)
                : new InstallVerificationFailed(error.Message));
            Exception? rollbackError = null;
            var cutoverRestored = !cutover;
            if (!committed && cutover)
            {
                try
                {
                    if (before is not null)
                    {
                        Restore(before,
                            restoreRootPlistSha ?? throw new IOException("Missing expected root launchd digest for rollback."),
                            restoreDaemonPlistSha ?? throw new IOException("Missing expected daemon launchd digest for rollback."),
                            beforeDigests);
                    }
                    else
                    {
                        _jobs.Remove();
                        _system.DeleteFileNoFollow(_layout.CurrentLinkPath);
                        _system.DeleteFileNoFollow(_layout.ReleaseStatePath);
                        _system.DeleteFileNoFollow(_layout.EngineBinaryStatePath);
                        _store.DeleteLaunchdDigests();
                    }

                    cutoverRestored = true;
                }
                catch (Exception rollback) when (Expected(rollback))
                {
                    rollbackError ??= rollback;
                }
            }

            // SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
            // System trust removal always runs independently of job/cutover rollback failures.
            if (!committed && newTrust)
            {
                try
                {
                    _tls.Remove(forceRemoveRecordedCa: true);
                }
                catch (Exception rollback) when (Expected(rollback))
                {
                    rollbackError ??= rollback;
                }
            }

            if (!committed && cutoverRestored)
            {
                try
                {
                    if (stagingName is not null)
                    {
                        _system.DeleteReleaseEntry(_layout.ReleasesDir, stagingName);
                        stagingName = null;
                    }

                    var expectedLink = before is null ? null : _staging.DirectoryOf(before.Current);
                    if (publishedNewTarget && target is not null &&
                        string.Equals(_system.ReadLink(_layout.CurrentLinkPath), expectedLink, StringComparison.Ordinal) &&
                        ObservedReleaseStateMatches(before))
                    {
                        _system.DeleteReleaseEntry(_layout.ReleasesDir, target.Version);
                        publishedNewTarget = false;
                    }
                }
                catch (Exception rollback) when (Expected(rollback))
                {
                    rollbackError ??= rollback;
                }
            }

            if (rollbackError is not null)
            {
                Advance(new InstallRollbackFailed(Translate(rollbackError).Message));
                throw new InstallerFailure(new UnavailableError(state.FailureReason!));
            }

            Advance(new InstallRollbackDone());
            throw new InstallerFailure(error with { Message = state.FailureReason! });
        }
        finally
        {
            verifiedPackage?.Dispose();
            if (!committed && stagingName is not null)
            {
                try
                {
                    _system.DeleteReleaseEntry(_layout.ReleasesDir, stagingName);
                }
                catch (Exception ex) when (Expected(ex))
                {
                }
            }
        }

        void Advance(InstallEvent evt)
        {
            var transition = InstallReconcileFsm.Step(state, evt with { OperationId = id },
                new FsmClock(_clock.GetUtcNow(), _clock.GetElapsedTime(initial)));
            if (!transition.Accepted)
            {
                throw new InstallerFailure(new ConflictError("Rejected an out-of-order installer transition."));
            }

            state = transition.NextState;
        }

        void RunStep(InstallStepKind step)
        {
            switch (step)
            {
                case InstallStepKind.VerifySignedReleaseManifest:
                    _staging.EnsureDefaultSourcePresentIfOmitted(options, operation == InstallOperation.Upgrade);
                    if (externalSource is not null &&
                        _system.ExternalPathOverlapsDirectory(_layout.ReleasesDir, externalSource))
                    {
                        throw new InstallerFailure(new InvalidValueError(
                            "Refusing a release source overlapping the SwitchBoard releases directory."));
                    }

                    (target, verifiedSequence, verifiedPackage) = _staging.Verify(options, before, policy);
                    if (operation == InstallOperation.Install)
                    {
                        policy = DefaultPolicyFor(_system.IsSandbox, _clock.GetUtcNow(), target.ParsedVersion().NaturalChannel);
                    }

                    break;
                case InstallStepKind.StageReleaseAndVerifyEngineBinary:
                    RootDirectory(_layout.BaseDir, Modes.PublicDir);
                    RootDirectory(_layout.ReleasesDir, Modes.PublicDir);
                    var requireCurrentCatalog = operation == InstallOperation.Install || _staging.IsSynthetic(options);
                    if (before?.Previous is { } saved && target is not null && saved.Version == target.Version)
                    {
                        // Re-applying the exact release after rollback can reuse the retained, reverified slot.
                        if (saved.Artifact != target.Artifact || saved.Engine.PinnedSha256Hex != target.Engine.PinnedSha256Hex ||
                            saved.Engine.Source != target.Engine.Source)
                        {
                            throw new InstallerFailure(new ConflictError("The retained release differs from the requested selection."));
                        }

                        reusingRetained = true;
                        _staging.VerifyInstalled(target, requireCurrentCatalog: requireCurrentCatalog);
                    }
                    else
                    {
                        stagingName = _system.CreateStagingDirectory(_layout.ReleasesDir);
                        _staging.Stage(options, target!, before?.Current, verifiedPackage, stagingName, requireCurrentCatalog);
                        var targetDir = _layout.ReleaseDir(target!.ParsedVersion());
                        if (_system.ListDirectoryNames(_layout.ReleasesDir).Contains(target.Version, StringComparer.OrdinalIgnoreCase))
                        {
                            if (string.Equals(before?.Current.Version, target.Version, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(before?.Previous?.Version, target.Version, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(_system.ReadLink(_layout.CurrentLinkPath), targetDir, StringComparison.OrdinalIgnoreCase) ||
                                (externalSource is not null && _system.ExternalPathOverlapsDirectory(targetDir, externalSource)))
                            {
                                throw new IOException($"Refusing to replace active or overlapping release directory '{target.Version}'.");
                            }

                            _system.DeleteReleaseEntry(_layout.ReleasesDir, target.Version);
                        }

                        _system.PublishStagedReleaseExclusive(_layout.ReleasesDir, stagingName, target.Version);
                        stagingName = null;
                        publishedNewTarget = true;
                    }

                    verifiedPackage?.Dispose();
                    verifiedPackage = null;
                    break;
                case InstallStepKind.ValidateActiveConfigWithTargetEngine:
                    // SECURITY INVARIANT: INV-SIGNED-RELEASES & PRES-ROOT-PLACEMENT
                    // Verify the published selected engine against its pin both before and inside the
                    // offline validation callback, outside the config-incompatibility catch block.
                    var engineVerificationFailed = false;
                    void VerifyTargetEngineBeforeExec()
                    {
                        try
                        {
                            _staging.VerifySelectedEngine(target!);
                        }
                        catch
                        {
                            engineVerificationFailed = true;
                            throw;
                        }
                    }

                    VerifyTargetEngineBeforeExec();
                    try
                    {
                        _system.VerifyEngineConfigOffline(_staging.EnginePath(target!), _layout.ActiveConfigPath, VerifyTargetEngineBeforeExec);
                    }
                    catch (Exception error) when (!engineVerificationFailed && Expected(error))
                    {
                        var decision = EngineUpgradePolicy.Evaluate(before!.Current.Engine.Validate(), target!.Artifact.EngineVersion,
                            options.ResetEngineBinary, options.NonInteractive, activeConfigCompatibleWithTargetEngine: false);
                        throw new InstallerFailure(new BusinessRuleError(decision.Reason));
                    }

                    break;
                case InstallStepKind.ReconcileAccountsAndSocketDirs:
                    ReconcileDirectories();
                    foreach (var user in operatorNames)
                    {
                        _system.AddOperator(user);
                    }

                    _store.WriteUpdatePolicy(policy);
                    break;
                case InstallStepKind.ReconcileScopedTlsAndSystemTrust:
                    var installing = operation == InstallOperation.Install;
                    newTrust = InstallerTls.ShouldRollbackNewTrust(_system.IsSandbox, options.TrustSystemCa, _store.ReadCaTrustRecord());
                    _tls.Reconcile(options.TrustSystemCa, installing);
                    break;
                case InstallStepKind.BackupAndReconcileServiceJobs:
                case InstallStepKind.RestoreSavedServiceJobsAndPreviousRelease:
                    var restore = operation == InstallOperation.Rollback;
                    if (restore)
                    {
                        target = before?.Previous ?? throw new InstallerFailure(new NotFoundError("No saved release."));
                    }

                    _staging.VerifyInstalled(target!, repairPermissions: operation == InstallOperation.Repair);
                    var expectedOutgoingDigests = before is not null &&
                        !string.Equals(before.Current.Version, target!.Version, StringComparison.Ordinal)
                        ? beforeDigests?.Find(before.Current.Version)
                        : null;
                    var expectedRestoreDigests = restore || reusingRetained
                        ? beforeDigests?.Find(target!.Version)
                        : null;
                    var preparedJobs = _jobs.Prepare(
                        before?.Current,
                        target!,
                        restore || reusingRetained,
                        expectedOutgoingDigests,
                        expectedRestoreDigests);
                    targetRootPlistSha = preparedJobs.TargetRootPlistSha256;
                    targetDaemonPlistSha = preparedJobs.TargetDaemonPlistSha256;
                    priorRootPlistSha = preparedJobs.OutgoingRootPlistSha256;
                    priorDaemonPlistSha = preparedJobs.OutgoingDaemonPlistSha256;
                    if (before is not null)
                    {
                        if (string.Equals(before.Current.Version, target!.Version, StringComparison.Ordinal))
                        {
                            restoreRootPlistSha = targetRootPlistSha;
                            restoreDaemonPlistSha = targetDaemonPlistSha;
                        }
                        else
                        {
                            restoreRootPlistSha = priorRootPlistSha;
                            restoreDaemonPlistSha = priorDaemonPlistSha;
                        }
                    }

                    cutover = true;
                    if (before is not null)
                    {
                        _jobs.Stop();
                    }

                    _store.WriteEngineBinaryState(target!.Engine.Validate());
                    _jobs.Start(target, targetRootPlistSha, targetDaemonPlistSha);
                    break;
                case InstallStepKind.VerifyRootAndDaemonTlsKey:
                case InstallStepKind.VerifyObservedPostState:
                    VerifyHealth(target!);
                    var committedCurrent = target!;
                    var committedPrevious = operation switch
                    {
                        InstallOperation.Install => null,
                        InstallOperation.Repair => before!.Previous,
                        _ => before!.Current,
                    };
                    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Rolling back a release never rewinds its sequence floor.
                    var nextSequence = MaxSequence(before?.LastManifestSequence, verifiedSequence);
                    committedState = new(1, committedCurrent, committedPrevious, _clock.GetUtcNow(), nextSequence);
                    if (operation == InstallOperation.Rollback)
                    {
                        _store.WriteReleaseState(committedState);
                        committed = true;
                        try
                        {
                            if (committedState.Current.ParsedVersion().CompareTo(LaunchdDigestsMinVersion) < 0)
                            {
                                _store.DeleteLaunchdDigests();
                            }
                            else
                            {
                                _store.WriteLaunchdDigests(new(
                                    1,
                                    new(committedState.Current.Version, targetRootPlistSha!, targetDaemonPlistSha!),
                                    new(before!.Current.Version, priorRootPlistSha!, priorDaemonPlistSha!)));
                            }

                            DeleteLegacyStateFiles();
                        }
                        catch (Exception ex) when (Expected(ex))
                        {
                            throw new IOException(
                                $"SwitchBoard {committedState.Current.Version} is active and committed, but post-commit cleanup did not finish: {ex.Message}", ex);
                        }
                    }
                    else
                    {
                        var nextPreviousDigests = operation switch
                        {
                            InstallOperation.Install => null,
                            InstallOperation.Repair => before!.Previous is { } prev ? beforeDigests?.Find(prev.Version) : null,
                            _ => new(before!.Current.Version, priorRootPlistSha!, priorDaemonPlistSha!),
                        };
                        _store.WriteLaunchdDigests(new(
                            1,
                            new(committedCurrent.Version, targetRootPlistSha!, targetDaemonPlistSha!),
                            nextPreviousDigests));
                        _store.WriteReleaseState(committedState);
                        committed = true;
                    }

                    break;
                case InstallStepKind.PruneOldReleases:
                    PruneReleasesAndLegacyState(committedState!, externalSource);
                    break;
                case InstallStepKind.UnsealGuardAndRestoreSystemProxy:
                    if (!_system.Exists(UnsealReceipt))
                    {
                        UnsealAndRecordReceipt();
                        break;
                    }

                    var rootPresence = _system.CheckServiceJobPresence(LaunchdJobRenderer.RootLabel);
                    if (rootPresence == ServiceJobPresence.Loaded)
                    {
                        UnsealAndRecordReceipt();
                        break;
                    }

                    if (rootPresence != ServiceJobPresence.Absent)
                    {
                        throw new IOException("Could not confirm whether com.switchboard.root is unloaded before resuming uninstall.");
                    }

                    if (_system.Exists(_layout.SystemProxyJournalPath) ||
                        !_system.ReadFileBounded(UnsealReceipt, 8).AsSpan().SequenceEqual("unsealed"u8))
                    {
                        throw new InvalidDataException("Cannot confirm the previous unseal.");
                    }

                    break;
                case InstallStepKind.UnloadAndRemoveServiceJobs:
                    _jobs.Remove();
                    if (_system.Exists(_layout.UpdaterPlistPath))
                    {
                        _system.UnloadServiceJob(LaunchdJobRenderer.UpdaterLabel, _layout.UpdaterPlistPath);
                        _system.DeleteFileNoFollow(_layout.UpdaterPlistPath);
                    }

                    break;
                case InstallStepKind.RemoveRecordedScopedCaTrust:
                    _tls.Remove();
                    break;
                case InstallStepKind.RemoveOwnedDirectoriesAndBinaries:
                    _system.DeleteDirectoryRecursive(_layout.BaseDir);
                    break;
                case InstallStepKind.ReportPreservedSharedResources:
                    break;
                default:
                    throw new InvalidOperationException("Unknown installation step.");
            }
        }

        void UnsealAndRecordReceipt()
        {
            _system.RequestRootLocalUnseal(_layout.LocalSocketPath);
            _system.PlaceFileAtomically(UnsealReceipt, "unsealed"u8, Modes.PrivateFile, RootUser, WheelGroup);
        }
    });

    private static long? MaxSequence(long? previous, long? verified) =>
        previous is null || verified > previous ? verified : previous;

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Fresh installs must never adopt or prune an existing installation whose state file is missing:
    // refuse whenever any `current` link, SwitchBoard launchd plist, or loaded/unverified Root or Daemon job exists.
    private void EnsureCleanFreshInstall()
    {
        if (_system.ReadLink(_layout.CurrentLinkPath) is not null)
        {
            throw new IOException("Cannot start a fresh install while a current release link already exists.");
        }

        if (_system.Exists(_layout.RootPlistPath) || _system.Exists(_layout.DaemonPlistPath))
        {
            throw new IOException("Refusing to replace an unowned launchd job.");
        }

        if (_system.CheckServiceJobPresence(LaunchdJobRenderer.RootLabel) != ServiceJobPresence.Absent ||
            _system.CheckServiceJobPresence(LaunchdJobRenderer.DaemonLabel) != ServiceJobPresence.Absent)
        {
            throw new IOException("Cannot start a fresh install while SwitchBoard launchd jobs are loaded or unverified.");
        }
    }

    private void AddCleanupPlanLines(List<string> lines, InstalledRelease? current, InstalledRelease? previous, bool isRepair)
    {
        var timing = isRepair ? "during repair" : "after successful verification";
        foreach (var entry in _system.ListDirectoryNames(_layout.ReleasesDir))
        {
            if (string.Equals(entry, current?.Version, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(entry, previous?.Version, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            lines.Add($"Remove unreferenced releases/{entry} {timing}.");
        }

        AddAbandonedOverridePlanLines(lines, current, timing);
        AddAbandonedOverridePlanLines(lines, previous, timing);

        if (_system.Exists(LegacyReleaseProvenancePath))
        {
            lines.Add($"Remove legacy state/release-provenance.json {timing}.");
        }

        if (_system.Exists(LegacyStagingJournalPath))
        {
            lines.Add($"Remove legacy state/staging-journal.json {timing}.");
        }
    }

    private void AddAbandonedOverridePlanLines(List<string> lines, InstalledRelease? release, string timing)
    {
        if (release is null)
        {
            return;
        }

        var activeOverride = release.Engine.Source == EngineBinarySource.AdminOverride
            ? "override-" + release.Engine.PinnedSha256Hex
            : null;
        foreach (var name in _system.ListDirectoryNames(_staging.DirectoryOf(release) + "/engine"))
        {
            if (name.StartsWith("override-", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(name, activeOverride, StringComparison.OrdinalIgnoreCase))
            {
                lines.Add($"Remove abandoned override {release.Version}/engine/{name} {timing}.");
            }
        }
    }

    private void PruneReleasesAndLegacyState(ReleaseState committed, string? externalSource)
    {
        try
        {
            var currentLink = _system.ReadLink(_layout.CurrentLinkPath);
            foreach (var entry in _system.ListDirectoryNames(_layout.ReleasesDir))
            {
                if (string.Equals(entry, committed.Current.Version, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(entry, committed.Previous?.Version, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var entryPath = _layout.ReleasesDir + "/" + entry;
                if (string.Equals(currentLink, entryPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException($"Refusing to delete active release link target '{entry}'.");
                }

                if (externalSource is not null && _system.ExternalPathOverlapsDirectory(entryPath, externalSource))
                {
                    throw new IOException($"Refusing to delete release entry '{entry}' overlapping the release source.");
                }

                _system.DeleteReleaseEntry(_layout.ReleasesDir, entry);
            }

            PruneAbandonedOverrides(committed.Current);
            if (committed.Previous is not null)
            {
                PruneAbandonedOverrides(committed.Previous);
            }

            DeleteLegacyStateFiles();
        }
        catch (Exception ex) when (Expected(ex))
        {
            throw new IOException(
                $"SwitchBoard {committed.Current.Version} is active and committed, but post-commit cleanup did not finish: {ex.Message}", ex);
        }
    }

    private void PruneAbandonedOverrides(InstalledRelease release)
    {
        var engineDir = _staging.DirectoryOf(release) + "/engine";
        var activeOverride = release.Engine.Source == EngineBinarySource.AdminOverride
            ? "override-" + release.Engine.PinnedSha256Hex
            : null;
        foreach (var name in _system.ListDirectoryNames(engineDir))
        {
            if (name.StartsWith("override-", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(name, activeOverride, StringComparison.OrdinalIgnoreCase))
            {
                _system.DeleteFileNoFollow(engineDir + "/" + name);
            }
        }
    }

    private void DeleteLegacyStateFiles()
    {
        _system.DeleteFileNoFollow(LegacyReleaseProvenancePath);
        _system.DeleteFileNoFollow(LegacyStagingJournalPath);
    }

    private void CheckSelection(ReleaseState state)
    {
        _jobs.VerifyLinks(state.Current);
        if (_store.ReadEngineBinaryState() != state.Current.Engine.Validate())
        {
            throw new InvalidDataException("Engine selection and release state differ. Run repair.");
        }
    }

    private bool ObservedReleaseStateMatches(ReleaseState? before)
    {
        var observed = _store.ReadReleaseState();
        return before is null
            ? observed is null
            : observed is not null &&
              string.Equals(observed.Current.Version, before.Current.Version, StringComparison.Ordinal) &&
              string.Equals(observed.Previous?.Version, before.Previous?.Version, StringComparison.Ordinal) &&
              observed.Current.Engine == before.Current.Engine;
    }

    private void Restore(
        ReleaseState before,
        string expectedRootPlistSha,
        string expectedDaemonPlistSha,
        LaunchdDigests? beforeDigests)
    {
        _staging.VerifyInstalled(before.Current);
        _jobs.Stop();
        _store.WriteEngineBinaryState(before.Current.Engine.Validate());
        _jobs.Start(before.Current, expectedRootPlistSha, expectedDaemonPlistSha);
        VerifyHealth(before.Current);
        if (beforeDigests is not null)
        {
            _store.WriteLaunchdDigests(beforeDigests);
        }
        else
        {
            _store.DeleteLaunchdDigests();
        }

        _store.WriteReleaseState(before);
    }

    private void VerifyHealth(InstalledRelease active)
    {
        _jobs.VerifyLinks(active);
        var hash = _tls.Observe();
        var start = _clock.GetTimestamp();
        for (var attempt = 1; ; attempt++)
        {
            var subcheck = "root local.sock";
            var serviceLabel = LaunchdJobRenderer.RootLabel;
            try
            {
                _system.CheckRootStatus(_layout.LocalSocketPath);
                subcheck = $"daemon HTTPS {DashboardHost}:{DashboardPort}";
                serviceLabel = LaunchdJobRenderer.DaemonLabel;
                _system.CheckDaemonTlsKey(DashboardHost, DashboardPort, hash);
                return;
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or TimeoutException or AuthenticationException)
            {
                var status = _system.IsSandbox ? null : _system.InspectServiceJob(serviceLabel);
                if (status is { HasExitedNonZero: true })
                {
                    throw new InstallerFailure(new UnavailableError(FormatExitedServiceFailure(subcheck, ex, status)));
                }

                var retryable = !_system.IsSandbox &&
                    ex is (IOException or SocketException or OperationCanceledException) &&
                    attempt < 120 &&
                    _clock.GetElapsedTime(start) < TimeSpan.FromSeconds(30);
                if (!retryable)
                {
                    throw FormatHealthFailure(subcheck, ex, status);
                }

                Task.Delay(TimeSpan.FromMilliseconds(250), _clock).GetAwaiter().GetResult();
            }
        }
    }

    private static string FormatExitedServiceFailure(string subcheck, Exception ex, ServiceJobStatus status)
    {
        var exitReason = status.LastExitCode is > 0
            ? $"exited with code {status.LastExitCode}"
            : $"terminated by signal {status.LastTerminatingSignal}";
        var processName = status.Label == LaunchdJobRenderer.DaemonLabel ? "switchboard-daemon" : "switchboard-root";
        var detail = SafeHealthDetail(ex);
        var suffix = detail is null ? "" : $"; {detail}";
        return $"Service {status.Label} {exitReason} during startup (check: {subcheck}{suffix}). Inspect unified logs for {processName}.";
    }

    private static InstallerFailure FormatHealthFailure(string subcheck, Exception ex, ServiceJobStatus? status)
    {
        var parts = new List<string>(2);
        if (SafeHealthDetail(ex) is { } detail)
        {
            parts.Add(detail);
        }

        if (status is not null)
        {
            var state = status.JobState ?? status.State ?? "unknown";
            var exit = status.LastExitCode is > 0
                ? $", last exit code={status.LastExitCode}"
                : !string.IsNullOrEmpty(status.LastTerminatingSignal)
                    ? $", last signal={status.LastTerminatingSignal}"
                    : "";
            parts.Add($"{status.Label} state={state}{exit}");
        }

        var context = parts.Count == 0 ? "" : $" ({string.Join("; ", parts)})";
        return ex is OperationCanceledException or TimeoutException
            ? new InstallerFailure(new TimeoutError($"Health check '{subcheck}' timed out{context}."))
            : new InstallerFailure(new UnavailableError($"Health check '{subcheck}' failed{context}."));
    }

    private static string? SafeHealthDetail(Exception ex) => ex switch
    {
        SocketException socket => socket.SocketErrorCode.ToString(),
        IOException or AuthenticationException when !string.IsNullOrWhiteSpace(ex.Message) => ex.Message,
        OperationCanceledException when !string.IsNullOrWhiteSpace(ex.Message) &&
            !ex.Message.Equals("The operation was canceled.", StringComparison.Ordinal) => ex.Message,
        TimeoutException when !string.IsNullOrWhiteSpace(ex.Message) &&
            !ex.Message.Equals("The operation has timed out.", StringComparison.Ordinal) => ex.Message,
        _ => null,
    };

    private void RootDirectory(string path, int mode = Modes.PrivateDir) =>
        _system.EnsureDirectory(path, mode, RootUser, WheelGroup);

    private void ReconcileDirectories()
    {
        _system.EnsureServiceAccountAndGroup();
        foreach (var directory in new[] { _layout.BaseDir, _layout.ReleasesDir, _layout.BaseDir + "/run",
            _layout.BaseDir + "/tls", _layout.TlsPublicDir, _layout.LaunchDaemonsDir, _layout.BinDir })
        {
            RootDirectory(directory, Modes.PublicDir);
        }

        foreach (var directory in new[] { _layout.RunEngineDir, _layout.AnchorsDir,
            _layout.TlsCaDir, _layout.EngineDir, _layout.EngineGeodataDir, _layout.EngineProvidersDir,
            _layout.EngineProvidersDir + "/proxy", _layout.EngineProvidersDir + "/rule" })
        {
            RootDirectory(directory);
        }

        // SECURITY INVARIANT: INV-STATE-LEAST-PRIVILEGE
        // Protect private records before granting traversal. The Daemon may read update-policy.json
        // and release-state.json to check for updates, but cannot create, replace or remove state.
        foreach (var path in new[] { _layout.CaTrustRecordPath, _layout.EngineBinaryStatePath,
            _layout.SystemProxyJournalPath, _layout.RevisionStatePath, _layout.EngineRunStatePath,
            _layout.LaunchdDigestsPath, LegacyStagingJournalPath, LegacyReleaseProvenancePath, UnsealReceipt })
        {
            _system.EnsurePrivateFileIfPresent(path);
        }

        _system.EnsureDirectory(_layout.StateDir, Modes.GroupDir, RootUser, DaemonGroup);
        _system.EnsureDirectory(_layout.RunRootDaemonDir, Modes.GroupDir, RootUser, ServiceUser);
        _system.EnsureDirectory(_layout.RunRootLocalDir, Modes.GroupDir, RootUser, OperatorsGroup);
        _system.EnsureDirectory(_layout.RunDaemonDir, Modes.GroupDir, ServiceUser, OperatorsGroup);
        _system.EnsureDirectory(_layout.DataDir, Modes.PrivateDir, ServiceUser, ServiceUser);
        _system.EnsureDirectory(_layout.TlsLeafDir, Modes.GroupDir, RootUser, ServiceUser);
    }

    public Result<IReadOnlyList<string>> OpsList() => Attempt(_system.ListOperators);
    public UnitResult OpsAdd(string user) => Mutate(() => _system.AddOperator(OperatorName(user)));
    public UnitResult OpsRemove(string user) => Mutate(() => _system.RemoveOperator(OperatorName(user)));

    internal string FormatInstallSummary(InstallerOptions options)
    {
        var state = _store.ReadReleaseState();
        var policy = _store.ReadUpdatePolicy();
        var operators = _system.ListOperators();
        var lines = new List<string>(4);
        if (state is not null)
        {
            var policyText = policy is null ? "" : $" ({policy.Channel}, {policy.Mode})";
            lines.Add($"Installed SwitchBoard {state.Current.Version}{policyText}.");
        }

        if (!_system.IsSandbox)
        {
            lines.Add("Services: com.switchboard.root (running), com.switchboard.daemon (running, HTTPS verified).");
            if (operators.Count > 0)
            {
                lines.Add($"Operators (_switchboard_ops): {string.Join(", ", operators)}");
            }

            lines.Add(options.TrustSystemCa
                ? "System TLS trust enabled for switchboard.localhost. Next: run 'switchboard ui' or 'switchboard doctor'."
                : "Next: run 'switchboard ui' as your desktop user (sets up browser trust automatically) or 'switchboard doctor'.");
        }

        return string.Join(Environment.NewLine, lines);
    }

    internal string FormatUpgradeSummary(InstallerOptions options)
    {
        var state = _store.ReadReleaseState();
        var policy = _store.ReadUpdatePolicy();
        var lines = new List<string>(3);
        if (state is not null)
        {
            var transition = state.Previous is { } previous
                ? $"{previous.Version} -> {state.Current.Version}"
                : state.Current.Version;
            var channelText = policy is null ? "" : $" ({policy.Channel})";
            lines.Add($"Upgraded SwitchBoard {transition}{channelText}.");
        }

        if (!_system.IsSandbox)
        {
            lines.Add("Services: com.switchboard.root (running), com.switchboard.daemon (running, HTTPS verified).");
            if (options.TrustSystemCa)
            {
                lines.Add("System TLS trust enabled for switchboard.localhost.");
            }
        }

        return string.Join(Environment.NewLine, lines);
    }

    private static string OperatorName(string user) =>
        user.Length is > 0 and <= 64 && char.IsAsciiLetterOrDigit(user[0]) &&
        user.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ? user :
        throw new InstallerFailure(new InvalidValueError("Invalid operator account name."));

    public Result<UpdatePolicy> UpdatePolicyShow() => Attempt(() =>
        _store.ReadUpdatePolicy() ?? UpdatePolicy.CreateDefault(_clock.GetUtcNow()));

    public UnitResult UpdatePolicySet(ReleaseChannel channel, UpdateMode mode, string? feedBaseUrl = null,
        bool clearFeedUrl = false) => Mutate(() =>
    {
        if (clearFeedUrl && feedBaseUrl is not null)
        {
            throw new InstallerFailure(new InvalidValueError("Cannot set and clear the feed URL together."));
        }

        if (_store.ReadReleaseState() is null)
        {
            throw new InstallerFailure(new NotFoundError("Install SwitchBoard before changing update policy."));
        }

        var feed = clearFeedUrl ? null : feedBaseUrl ?? _store.ReadUpdatePolicy()?.FeedBaseUrl;
        _store.WriteUpdatePolicy(Require(UpdatePolicy.Create(channel, mode, _clock.GetUtcNow(), feed)));
    });

    public UnitResult EngineSetBinary(string path, string expectedSha256Hex) =>
        !string.IsNullOrWhiteSpace(path) && MihomoReleaseCatalog.IsSha256Hex(expectedSha256Hex)
            ? ChangeEngine(path, expectedSha256Hex) : new InvalidValueError("Supply a path and a lowercase SHA-256 digest.");
    public UnitResult EngineResetBinary() => ChangeEngine(null, null);

    private UnitResult ChangeEngine(string? path, string? pin) => Mutate(() =>
    {
        var before = _store.ReadReleaseState() ?? throw new InstallerFailure(new NotFoundError("No installed release."));
        CheckSelection(before);
        if (_system.Exists(UnsealReceipt))
        {
            throw new InstallerFailure(new ConflictError("Finish the interrupted uninstall before changing the engine."));
        }

        var current = before.Current;
        var engine = path is null ? _staging.Bundled(current.Artifact) :
            Require(EngineBinaryState.Create(EngineBinarySource.AdminOverride, pin, "AdminOverride",
                current.Artifact.EngineVersion, _clock.GetUtcNow()));
        if (engine.Source == current.Engine.Source && engine.PinnedSha256Hex == current.Engine.PinnedSha256Hex)
        {
            _staging.VerifyInstalled(current);
            return;
        }

        _staging.VerifyInstalled(current);
        var beforeDigests = _store.ReadLaunchdDigests();
        var (currentRootPlistSha, currentDaemonPlistSha) =
            _jobs.VerifySavedAndLivePlists(current, beforeDigests?.Find(current.Version));
        var target = current with { Engine = EngineBinaryStateDocument.From(engine) };
        var candidate = _staging.EnginePath(target);
        byte[]? candidateBytes = null;
        if (path is not null)
        {
            var fullPath = Path.GetFullPath(path);
            if (_system.ExternalPathOverlapsDirectory(_layout.BaseDir, fullPath))
            {
                throw new InstallerFailure(new InvalidValueError(
                    "Refusing an engine binary path overlapping the SwitchBoard directory."));
            }

            candidateBytes = _system.ReadExternalInputBounded(fullPath, ReleaseStaging.MaxBinary);
            _staging.VerifyCandidateBytes(candidateBytes, engine.PinnedSha256Hex);
        }

        var placedCandidate = false;
        var switched = false;
        var committedEngine = false;
        try
        {
            if (candidateBytes is not null)
            {
                _system.PlaceFileAtomically(candidate, candidateBytes, Modes.PublicDir, RootUser, WheelGroup);
                placedCandidate = true;
                _staging.VerifyPublishedBinary(candidate, engine.PinnedSha256Hex);
            }

            _staging.VerifyInstalled(target);
            void VerifyChangedEngineBeforeExec() => _staging.VerifySelectedEngine(target);
            VerifyChangedEngineBeforeExec();
            _system.VerifyEngineConfigOffline(candidate, _layout.ActiveConfigPath, VerifyChangedEngineBeforeExec);

            switched = true;
            _jobs.Stop();
            _store.WriteEngineBinaryState(engine);
            _jobs.Start(target, currentRootPlistSha, currentDaemonPlistSha);
            VerifyHealth(target);
            _store.WriteLaunchdDigests(new(
                1,
                new(current.Version, currentRootPlistSha, currentDaemonPlistSha),
                before.Previous is { } prev ? beforeDigests?.Find(prev.Version) : null));
            _store.WriteReleaseState(before with { Current = target });
            committedEngine = true;
        }
        catch (Exception e) when (Expected(e))
        {
            if (switched && !committedEngine)
            {
                Restore(before, currentRootPlistSha, currentDaemonPlistSha, beforeDigests);
            }

            if (!committedEngine && placedCandidate && ObservedReleaseStateMatches(before))
            {
                _system.DeleteFileNoFollow(candidate);
            }

            throw;
        }

        try
        {
            PruneAbandonedOverrides(target);
            DeleteLegacyStateFiles();
        }
        catch (Exception ex) when (Expected(ex))
        {
            throw new IOException(
                $"Engine selection {target.Engine.Source} ({target.Engine.PinnedSha256Hex}) remains committed for release {current.Version}, but post-commit cleanup did not finish: {ex.Message}",
                ex);
        }
    });

    private UnitResult Mutate(Action action)
    {
        var result = Attempt(() =>
        {
            using var lease = _system.AcquireLock();
            action();
            return true;
        });
        return result.IsSuccess ? UnitResult.Success() : UnitResult.Failure(result.Error);
    }

    private static Result<T> Attempt<T>(Func<T> action)
    {
        try
        {
            return action();
        }
        catch (Exception e) when (Expected(e))
        {
            return Translate(e);
        }
    }

    private static bool Expected(Exception e) => e is InstallerFailure or IOException or UnauthorizedAccessException or
        InvalidDataException or JsonException or CryptographicException or ArgumentException or InvalidOperationException or
        Win32Exception or AuthenticationException or OperationCanceledException or TimeoutException;

    private static Error Translate(Exception e) => e switch
    {
        InstallerFailure failure => failure.Error,
        UnauthorizedAccessException => new UnauthorizedError("Administrator access is required for this operation."),
        JsonException or InvalidDataException => new ValidationFailedError("Invalid installer state or identity."),
        OperationCanceledException or TimeoutException => new TimeoutError("Installer operation timed out."),
        IOException io => new UnavailableError(io.Message),
        _ => new UnavailableError($"Installation operation failed ({e.GetType().Name})."),
    };
}
