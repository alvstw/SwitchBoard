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
                    if (old.ParsedVersion().CompareTo(state.Current.ParsedVersion()) <= 0)
                    {
                        lines.Add($"Prune {old.Version} after successful verification.");
                    }
                    else if (options.Version is null)
                    {
                        lines.Add($"Prune {old.Version} after successful verification unless reinstalling {old.Version}.");
                    }
                    else if (!string.Equals(old.Version, options.Version, StringComparison.Ordinal))
                    {
                        lines.Add($"Prune {old.Version} after successful verification.");
                    }
                }

                AddStagingJournalPlanLines(lines, state.Current.Version, state.Previous?.Version, isRepair: false);
                AddTrackedOverridePlanLines(lines, state, isRepair: false);
            }
        }
        else if (operation == InstallOperation.Repair && _store.ReadReleaseState() is { } repairState)
        {
            AddStagingJournalPlanLines(lines, repairState.Current.Version, repairState.Previous?.Version, isRepair: true);
            AddTrackedOverridePlanLines(lines, repairState, isRepair: true);
        }
        else if (operation == InstallOperation.Install && _store.ReadReleaseState() is null)
        {
            AddStagingJournalPlanLines(lines, keepCurrent: null, keepPrevious: null, isRepair: false);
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
        var initialJournal = before is not null && operation != InstallOperation.Uninstall
            ? _store.ReadStagingJournal()
            : null;
        var beforeProvenance = before is not null && operation != InstallOperation.Uninstall
            ? ReconcileProvenanceFromJournal(before, _store.ReadReleaseProvenance(), initialJournal, isRepair: operation == InstallOperation.Repair)
            : null;
        if (before is not null && operation != InstallOperation.Uninstall)
        {
            initialJournal = _store.ReadStagingJournal();
        }

        var target = before?.Current;
        long? verifiedSequence = null;
        IReleasePackageReader? verifiedPackage = null;
        DirectoryIdentity? stagedRoot = null;
        DirectoryIdentity? targetRootIdentity = null;
        DirectoryIdentity? restoreRootIdentity = null;
        var reusingRetained = false;
        var placedMissingTargetRootPlist = false;
        var placedMissingTargetDaemonPlist = false;
        FileIdentity? placedMissingTargetRootPlistId = null;
        FileIdentity? placedMissingTargetDaemonPlistId = null;
        var stagedDirs = new Dictionary<string, DirectoryIdentity>(StringComparer.Ordinal);
        var stagedFiles = new List<RecordedAllowedFile>();
        string? targetRootPlistSha = null;
        string? targetDaemonPlistSha = null;
        string? priorRootPlistSha = null;
        string? priorDaemonPlistSha = null;
        string? restoreRootPlistSha = null;
        string? restoreDaemonPlistSha = null;
        var cutover = false;
        var journalWritten = false;
        var temporaryProvenanceJournalWritten = false;
        var attachedPendingProvenanceToExistingJournal = false;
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
                    if (targetRootIdentity is { } finalIdentity &&
                        _system.ReadDirectoryIdentity(_staging.DirectoryOf(verifiedState.Current)) != finalIdentity)
                    {
                        throw new IOException($"Release directory identity for {verifiedState.Current.Version} changed after commit.");
                    }
                }
                catch (Exception ex) when (committed && committedState is not null && Expected(ex))
                {
                    throw new IOException(
                        $"Release {committedState.Current.Version} remains committed, but post-commit verification failed.", ex);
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
                            restoreRootIdentity ?? throw new IOException("Missing expected release directory identity for rollback."));
                    }
                    else
                    {
                        _jobs.Remove();
                        _system.DeleteFileNoFollow(_layout.CurrentLinkPath);
                        _system.DeleteFileNoFollow(_layout.ReleaseStatePath);
                        _system.DeleteFileNoFollow(_layout.EngineBinaryStatePath);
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

            // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
            // Delete staged release binaries or clear temporary pending provenance only after confirming
            // cutover rollback succeeded, `current` matches the restored state, and release-state.json
            // is positively observed to match `before` (so pending provenance is never lost when a
            // release-state rename succeeded before readback or compensation failed).
            if (!committed && cutoverRestored)
            {
                var expectedLink = before is null ? null : _staging.DirectoryOf(before.Current);
                if (journalWritten)
                {
                    try
                    {
                        if (string.Equals(_system.ReadLink(_layout.CurrentLinkPath), expectedLink, StringComparison.Ordinal) &&
                            ObservedReleaseStateMatches(before))
                        {
                            if (before is null || EnsureRetainedProvenanceSafeBeforeJournalClear(before))
                            {
                                CleanupRecordedStagingJournal(before?.Current.Version, before?.Previous?.Version, externalSource: null);
                            }
                        }
                    }
                    catch (Exception rollback) when (Expected(rollback))
                    {
                        rollbackError ??= rollback;
                    }
                }
                else
                {
                    try
                    {
                        if (string.Equals(_system.ReadLink(_layout.CurrentLinkPath), expectedLink, StringComparison.Ordinal) &&
                            ObservedReleaseStateMatches(before))
                        {
                            // Clean up only the previously absent plist(s) that THIS invocation actually published
                            // via RENAME_EXCL (verified by exact exclusive file (device, inode) and digest so a
                            // competing byte-identical administrator file that triggered EEXIST is never deleted).
                            if (reusingRetained && _store.ReadReleaseProvenance() is { PendingRegeneration: { } retainedRegen } currentProv &&
                                currentProv.Previous is { } retainedPrevSlot &&
                                string.Equals(retainedRegen.Version, retainedPrevSlot.Version, StringComparison.Ordinal))
                            {
                                if (placedMissingTargetRootPlistId is { } placedRootId &&
                                    retainedRegen.ExpectedRootPlistSha256Hex is not null)
                                {
                                    _system.DeleteVerifiedReleaseFile(
                                        _layout.ReleasesDir,
                                        retainedPrevSlot.Version,
                                        retainedPrevSlot.RootIdentity,
                                        "launchd",
                                        LaunchdJobRenderer.RootLabel + ".plist",
                                        retainedRegen.ExpectedRootPlistSha256Hex,
                                        expectedFileIdentity: placedRootId,
                                        skipIfFileIdentityDiffers: true);
                                }

                                if (placedMissingTargetDaemonPlistId is { } placedDaemonId &&
                                    retainedRegen.ExpectedDaemonPlistSha256Hex is not null)
                                {
                                    _system.DeleteVerifiedReleaseFile(
                                        _layout.ReleasesDir,
                                        retainedPrevSlot.Version,
                                        retainedPrevSlot.RootIdentity,
                                        "launchd",
                                        LaunchdJobRenderer.DaemonLabel + ".plist",
                                        retainedRegen.ExpectedDaemonPlistSha256Hex,
                                        expectedFileIdentity: placedDaemonId,
                                        skipIfFileIdentityDiffers: true);
                                }

                                _store.WriteReleaseProvenance(currentProv with { PendingRegeneration = null });
                            }

                            // On same-version repair where Restore activated regenerated definitions (H2),
                            // keep any existing journal crash-consistent with H2 (updating same-version
                            // AllowedFiles and clearing obsolete PendingRetirement/PendingProvenance) BEFORE
                            // writing repaired provenance, then clear temporary pending markers afterward.
                            if (operation == InstallOperation.Repair && before is not null &&
                                cutover && restoreRootPlistSha is not null && restoreDaemonPlistSha is not null)
                            {
                                var repairedProvenance = BuildNextProvenance(
                                    InstallOperation.Repair,
                                    before,
                                    beforeProvenance,
                                    initialJournal,
                                    stagedRoot: null,
                                    restoreRootPlistSha,
                                    restoreDaemonPlistSha,
                                    priorRootPlistSha: null,
                                    priorDaemonPlistSha: null);
                                var repairExisting = _store.ReadStagingJournal();
                                var sameVersionRepairJournal = repairExisting is not null &&
                                    string.Equals(repairExisting.Version, before.Current.Version, StringComparison.Ordinal) &&
                                    repairExisting.QuarantineName is null && repairExisting.StagingName is null;
                                var clearObsoleteRepairRetirement = repairExisting is not null &&
                                    IsObsoletePendingRetirement(repairExisting.PendingRetirement, before, repairedProvenance);
                                if (sameVersionRepairJournal)
                                {
                                    _store.WriteStagingJournal(repairExisting! with
                                    {
                                        AllowedFiles = MergeRegeneratedAllowedFiles(
                                            repairExisting!.AllowedFiles,
                                            before.Current,
                                            restoreRootPlistSha,
                                            restoreDaemonPlistSha,
                                            repairedProvenance.Current.TrackedOverrideSha256s),
                                        PendingRetirement = clearObsoleteRepairRetirement ? null : repairExisting!.PendingRetirement,
                                        PendingProvenance = repairedProvenance,
                                        RegeneratedPlistsForVersion = before.Current.Version,
                                    });
                                }
                                else if (repairExisting is not null &&
                                    (clearObsoleteRepairRetirement ||
                                     repairExisting.PendingProvenance is not null ||
                                     repairExisting.RegeneratedPlistsForVersion is not null))
                                {
                                    _store.WriteStagingJournal(repairExisting with
                                    {
                                        PendingRetirement = clearObsoleteRepairRetirement ? null : repairExisting.PendingRetirement,
                                        PendingProvenance = null,
                                        RegeneratedPlistsForVersion = null,
                                    });
                                    attachedPendingProvenanceToExistingJournal = false;
                                }

                                _store.WriteReleaseProvenance(repairedProvenance);
                                if (sameVersionRepairJournal)
                                {
                                    var refreshed = _store.ReadStagingJournal();
                                    if (refreshed is not null)
                                    {
                                        _store.WriteStagingJournal(refreshed with
                                        {
                                            PendingProvenance = null,
                                            RegeneratedPlistsForVersion = null,
                                        });
                                    }

                                    attachedPendingProvenanceToExistingJournal = false;
                                }
                            }

                            if ((temporaryProvenanceJournalWritten || attachedPendingProvenanceToExistingJournal) &&
                                (before is null || EnsureRetainedProvenanceSafeBeforeJournalClear(before)))
                            {
                                if (temporaryProvenanceJournalWritten)
                                {
                                    _store.DeleteStagingJournal();
                                }
                                else if (_store.ReadStagingJournal() is { PendingProvenance: not null } existing)
                                {
                                    _store.WriteStagingJournal(existing with
                                    {
                                        PendingProvenance = null,
                                        RegeneratedPlistsForVersion = null,
                                    });
                                }
                            }
                        }
                    }
                    catch (Exception rollback) when (Expected(rollback))
                    {
                        rollbackError ??= rollback;
                    }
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
                    if (before is not null)
                    {
                        beforeProvenance ??= EnsureLegacyProvenancePersisted(before, initialJournal, isRepair: false);
                        var activeDurable = FindDurableSlotIdentity(beforeProvenance, initialJournal, before.Current.Version)
                            ?? throw new IOException($"Missing recorded provenance for outgoing release {before.Current.Version}.");
                        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(before.Current)) != activeDurable.RootIdentity)
                        {
                            throw new IOException($"Outgoing release directory identity for {before.Current.Version} does not match the recorded installer provenance.");
                        }
                    }

                    RootDirectory(_layout.BaseDir, Modes.PublicDir);
                    RootDirectory(_layout.ReleasesDir, Modes.PublicDir);
                    if (before?.Previous is { } saved && target is not null && saved.Version == target.Version)
                    {
                        // Re-applying the exact release after rollback can reuse the retained, reverified slot.
                        if (saved.Artifact != target.Artifact || saved.Engine.PinnedSha256Hex != target.Engine.PinnedSha256Hex ||
                            saved.Engine.Source != target.Engine.Source)
                        {
                            throw new InstallerFailure(new ConflictError("The retained release differs from the requested selection."));
                        }

                        var retainedDurable = FindDurableSlotIdentity(beforeProvenance, initialJournal, saved.Version);
                        if (retainedDurable is null)
                        {
                            throw new IOException($"Cannot reuse retained release {saved.Version} without recorded installer provenance.");
                        }

                        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(saved)) != retainedDurable.Value.RootIdentity)
                        {
                            throw new IOException($"Retained release directory identity for {saved.Version} does not match the recorded installer provenance.");
                        }

                        reusingRetained = true;
                        _staging.VerifyInstalled(target, requireCurrentCatalog: true);
                    }
                    else
                    {
                        var (stagingName, rootId) = PrepareRecordedStagingSlot(
                            target!,
                            before,
                            externalSource);
                        journalWritten = true;
                        stagedRoot = rootId;
                        stagedDirs.Clear();
                        stagedFiles.Clear();
                        _staging.Stage(
                            options,
                            target!,
                            before?.Current,
                            verifiedPackage,
                            stagingName,
                            rootId,
                            beforeExclusiveDirectoryRename: (relDir, dirId) =>
                            {
                                stagedDirs[relDir] = dirId;
                                _store.WriteStagingJournal(new(
                                    1,
                                    target!.Version,
                                    rootId.Device,
                                    rootId.Inode,
                                    stagedFiles.ToArray(),
                                    _clock.GetUtcNow(),
                                    StagingName: stagingName,
                                    AllowedDirectories: DarwinFiles.CompactDirectoryIdentities(stagedDirs)));
                            },
                            beforeExclusiveFileRename: (relPath, sha, fileId) =>
                            {
                                stagedFiles.Add(new(relPath, sha, fileId.Device, fileId.Inode));
                                _store.WriteStagingJournal(new(
                                    1,
                                    target!.Version,
                                    rootId.Device,
                                    rootId.Inode,
                                    stagedFiles.ToArray(),
                                    _clock.GetUtcNow(),
                                    StagingName: stagingName,
                                    AllowedDirectories: DarwinFiles.CompactDirectoryIdentities(stagedDirs)));
                            });
                        _system.PublishStagedReleaseExclusive(_layout.ReleasesDir, stagingName, target!.Version, rootId);
                        _store.WriteStagingJournal(new(
                            1,
                            target.Version,
                            rootId.Device,
                            rootId.Inode,
                            stagedFiles.ToArray(),
                            _clock.GetUtcNow(),
                            AllowedDirectories: DarwinFiles.CompactDirectoryIdentities(stagedDirs)));
                    }
                    verifiedPackage?.Dispose();
                    verifiedPackage = null;
                    break;
                case InstallStepKind.ValidateActiveConfigWithTargetEngine:
                    // SECURITY INVARIANT: INV-SIGNED-RELEASES & PRES-ROOT-PLACEMENT
                    // Verify the published selected engine against its signed pin and recorded release-root,
                    // engine-directory, and engine-file identities after publication and immediately before
                    // offline execution (outside the config-compatibility catch block so engine tampering
                    // surfaces as a security/provenance refusal rather than config incompatibility).
                    var engineRootId = stagedRoot
                        ?? FindDurableSlotIdentity(beforeProvenance, initialJournal, target!.Version)?.RootIdentity
                        ?? throw new IOException($"Missing recorded directory identity for target release {target!.Version}.");
                    DirectoryIdentity? expectedEngineDirId = journalWritten && stagedDirs.TryGetValue("engine", out var stagedEngineDirId)
                        ? stagedEngineDirId
                        : null;
                    var selectedEngineRelPath = target!.Engine.Source == EngineBinarySource.AdminOverride
                        ? "engine/override-" + target.Engine.PinnedSha256Hex
                        : "engine/mihomo";
                    FileIdentity? expectedEngineFileId = journalWritten
                        ? stagedFiles.FirstOrDefault(f => string.Equals(f.RelativePath, selectedEngineRelPath, StringComparison.Ordinal))?.ExpectedFileIdentity
                        : null;
                    var engineVerificationFailed = false;
                    void VerifyTargetEngineBeforeExec()
                    {
                        try
                        {
                            _staging.VerifySelectedEngine(target!, engineRootId, expectedEngineDirId, expectedEngineFileId);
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
                    if (before is not null && beforeProvenance is null)
                    {
                        beforeProvenance = EnsureLegacyProvenancePersisted(before, initialJournal, isRepair: operation == InstallOperation.Repair);
                    }

                    var restore = operation == InstallOperation.Rollback;
                    if (restore)
                    {
                        target = before?.Previous ?? throw new InstallerFailure(new NotFoundError("No saved release."));
                    }

                    // Enforce observed directory identity on Current/outgoing slot BEFORE repair permission
                    // repairs, saved plist overwrites, or service shutdown.
                    if (before is not null)
                    {
                        var beforeCurrentDurable = FindDurableSlotIdentity(beforeProvenance, initialJournal, before.Current.Version)
                            ?? throw new IOException($"Cannot operate on release {before.Current.Version} without recorded installer provenance.");
                        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(before.Current)) != beforeCurrentDurable.RootIdentity)
                        {
                            throw new IOException(operation == InstallOperation.Repair
                                ? $"Active release directory identity for {before.Current.Version} does not match the recorded installer provenance."
                                : $"Outgoing release directory identity for {before.Current.Version} does not match the recorded installer provenance.");
                        }

                        restoreRootIdentity = beforeCurrentDurable.RootIdentity;
                    }

                    var preserveSavedTargetPlists = restore || reusingRetained;
                    var restoreDurable = preserveSavedTargetPlists
                        ? FindDurableSlotIdentity(beforeProvenance, initialJournal, target!.Version)
                        : null;
                    if (preserveSavedTargetPlists && beforeProvenance is not null && restoreDurable is null)
                    {
                        throw new IOException(restore
                            ? $"Cannot roll back to release {target!.Version} because it has no recorded installer provenance."
                            : $"Cannot reuse retained release {target!.Version} without recorded installer provenance.");
                    }

                    if (preserveSavedTargetPlists && restoreDurable is { } targetDurable)
                    {
                        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target!)) != targetDurable.RootIdentity)
                        {
                            throw new IOException($"Release directory identity for {target!.Version} does not match the recorded installer provenance.");
                        }

                        if (restore && (targetDurable.RootPlistSha256 is null || targetDurable.DaemonPlistSha256 is null))
                        {
                            throw new IOException($"Cannot roll back to release {target!.Version} because its recorded launchd plist digests are incomplete.");
                        }

                        targetRootIdentity = targetDurable.RootIdentity;
                    }
                    else if (stagedRoot is { } stagedId)
                    {
                        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target!)) != stagedId)
                        {
                            throw new IOException($"Release directory identity for {target!.Version} changed after staging.");
                        }

                        targetRootIdentity = stagedId;
                    }
                    else if (operation == InstallOperation.Repair && restoreRootIdentity is { } repairId)
                    {
                        targetRootIdentity = repairId;
                    }

                    var expectedTargetRootIdentity = targetRootIdentity
                        ?? throw new IOException($"Missing recorded directory identity for target release {target!.Version}.");

                    _staging.VerifyInstalled(
                        target!,
                        repairPermissions: operation == InstallOperation.Repair,
                        expectedRootIdentity: expectedTargetRootIdentity);

                    var transitioning = before is not null && !string.Equals(before.Current.Version, target!.Version, StringComparison.Ordinal);
                    var outgoingDurable = transitioning
                        ? FindDurableSlotIdentity(beforeProvenance, initialJournal, before!.Current.Version)
                        : null;
                    if (transitioning && beforeProvenance is not null && outgoingDurable is null)
                    {
                        throw new IOException($"Cannot transition from release {before!.Current.Version} without recorded installer provenance.");
                    }

                    if (outgoingDurable is { } od && (od.RootPlistSha256 is null || od.DaemonPlistSha256 is null))
                    {
                        throw new IOException($"Cannot transition from release {before!.Current.Version} because its recorded launchd plist digests are incomplete. Run repair first.");
                    }

                    // Persist durable publication provenance right before ServiceJobs.Prepare writes:
                    // - For Repair: PendingRegeneration immediately after read-only Pass 1 preflight succeeds.
                    // - For incomplete retained reuse: PendingRegeneration immediately before each exclusive
                    //   RENAME_EXCL with the exact temp-file (device, inode), so a competing byte-identical file
                    //   that triggers EEXIST can never be deleted by compensation or crash recovery.
                    // - For newly staged Install/Upgrade: update staging-journal.json immediately before each
                    //   exclusive RENAME_EXCL with that plist's exact temp-file (device, inode), so a competing
                    //   byte-identical plist inside releases/<target>/launchd/ is never accepted or deleted.
                    Action? beforePlistWrites = null;
                    Action<string, FileIdentity>? beforeExclusiveTargetPlistRename = null;
                    Action<string, FileIdentity>? onExclusiveTargetPlistPlaced = null;
                    if (beforeProvenance is not null)
                    {
                        if (operation == InstallOperation.Repair)
                        {
                            var (renderedRoot, renderedDaemon) = _jobs.RenderedPlistDigests();
                            beforePlistWrites = () =>
                            {
                                beforeProvenance = beforeProvenance with
                                {
                                    PendingRegeneration = new(
                                        target!.Version,
                                        renderedRoot,
                                        renderedDaemon,
                                        RootWasAbsent: false,
                                        DaemonWasAbsent: false),
                                };
                                _store.WriteReleaseProvenance(beforeProvenance);
                            };
                        }
                        else if (reusingRetained && restoreDurable is { } retainedCheck &&
                            (retainedCheck.RootPlistSha256 is null || retainedCheck.DaemonPlistSha256 is null))
                        {
                            var (renderedRoot, renderedDaemon) = _jobs.RenderedPlistDigests();
                            beforeExclusiveTargetPlistRename = (label, fileId) =>
                            {
                                var prevPending = beforeProvenance.PendingRegeneration is { } existing &&
                                    string.Equals(existing.Version, target!.Version, StringComparison.Ordinal)
                                    ? existing
                                    : null;
                                var updatedPending = label == LaunchdJobRenderer.RootLabel
                                    ? new PendingPlistRegeneration(
                                        target!.Version,
                                        renderedRoot,
                                        prevPending?.ExpectedDaemonPlistSha256Hex,
                                        RootWasAbsent: true,
                                        DaemonWasAbsent: prevPending?.DaemonWasAbsent ?? false,
                                        RootPlistDevice: fileId.Device,
                                        RootPlistInode: fileId.Inode,
                                        DaemonPlistDevice: prevPending?.DaemonPlistDevice,
                                        DaemonPlistInode: prevPending?.DaemonPlistInode)
                                    : new PendingPlistRegeneration(
                                        target!.Version,
                                        prevPending?.ExpectedRootPlistSha256Hex,
                                        renderedDaemon,
                                        RootWasAbsent: prevPending?.RootWasAbsent ?? false,
                                        DaemonWasAbsent: true,
                                        RootPlistDevice: prevPending?.RootPlistDevice,
                                        RootPlistInode: prevPending?.RootPlistInode,
                                        DaemonPlistDevice: fileId.Device,
                                        DaemonPlistInode: fileId.Inode);
                                beforeProvenance = beforeProvenance with { PendingRegeneration = updatedPending };
                                _store.WriteReleaseProvenance(beforeProvenance);
                            };
                            onExclusiveTargetPlistPlaced = (label, fileId) =>
                            {
                                if (label == LaunchdJobRenderer.RootLabel)
                                {
                                    placedMissingTargetRootPlistId = fileId;
                                }
                                else
                                {
                                    placedMissingTargetDaemonPlistId = fileId;
                                }
                            };
                        }
                    }

                    if (journalWritten && stagedRoot is { } activeStagedRoot)
                    {
                        var (renderedRoot, renderedDaemon) = _jobs.RenderedPlistDigests();
                        beforeExclusiveTargetPlistRename = (label, fileId) =>
                        {
                            var relPath = "launchd/" + label + ".plist";
                            var digest = label == LaunchdJobRenderer.RootLabel ? renderedRoot : renderedDaemon;
                            stagedFiles.RemoveAll(f => string.Equals(f.RelativePath, relPath, StringComparison.Ordinal));
                            stagedFiles.Add(new(relPath, digest, fileId.Device, fileId.Inode));
                            _store.WriteStagingJournal(new(
                                1,
                                target!.Version,
                                activeStagedRoot.Device,
                                activeStagedRoot.Inode,
                                stagedFiles.ToArray(),
                                _clock.GetUtcNow(),
                                AllowedDirectories: DarwinFiles.CompactDirectoryIdentities(stagedDirs)));
                        };
                    }

                    DirectoryIdentity? expectedTargetLaunchdDirId = journalWritten &&
                        stagedDirs.TryGetValue("launchd", out var recordedStagedLaunchdId)
                        ? recordedStagedLaunchdId
                        : null;
                    var preparedJobs = _jobs.Prepare(
                        before?.Current,
                        target!,
                        preserveSavedTargetPlists,
                        expectedTargetRootIdentity,
                        restoreRootIdentity,
                        restoreDurable?.RootPlistSha256,
                        restoreDurable?.DaemonPlistSha256,
                        outgoingDurable?.RootPlistSha256,
                        outgoingDurable?.DaemonPlistSha256,
                        fillMissingSavedTargetPlists: reusingRetained,
                        beforeWrites: beforePlistWrites,
                        beforeExclusiveTargetPlistRename: beforeExclusiveTargetPlistRename,
                        onExclusiveTargetPlistPlaced: onExclusiveTargetPlistPlaced,
                        expectedTargetLaunchdDirIdentity: expectedTargetLaunchdDirId);
                    targetRootPlistSha = preparedJobs.TargetRootPlistSha256;
                    targetDaemonPlistSha = preparedJobs.TargetDaemonPlistSha256;
                    priorRootPlistSha = preparedJobs.OutgoingRootPlistSha256;
                    priorDaemonPlistSha = preparedJobs.OutgoingDaemonPlistSha256;
                    placedMissingTargetRootPlist = preparedJobs.PlacedMissingTargetRootPlist;
                    placedMissingTargetDaemonPlist = preparedJobs.PlacedMissingTargetDaemonPlist;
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
                    _jobs.Start(target, targetRootPlistSha, targetDaemonPlistSha, expectedTargetRootIdentity);
                    break;
                case InstallStepKind.VerifyRootAndDaemonTlsKey:
                case InstallStepKind.VerifyObservedPostState:
                    VerifyHealth(target!);
                    var commitRootIdentity = targetRootIdentity
                        ?? throw new IOException($"Missing recorded directory identity for target release {target!.Version}.");
                    if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target!)) != commitRootIdentity)
                    {
                        throw new IOException($"Release directory identity for {target!.Version} changed before committing release state.");
                    }

                    var previous = operation == InstallOperation.Repair ? before?.Previous : before?.Current;
                    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Rolling back a release never rewinds its sequence floor.
                    var nextSequence = MaxSequence(before?.LastManifestSequence, verifiedSequence);
                    committedState = new(1, target!, previous, _clock.GetUtcNow(), nextSequence);
                    var pendingRetirement = operation == InstallOperation.Upgrade
                        ? BuildPendingRetirement(committedState, before?.Previous, beforeProvenance, initialJournal)
                        : null;
                    var nextProvenance = BuildNextProvenance(
                        operation,
                        committedState,
                        beforeProvenance,
                        initialJournal,
                        stagedRoot,
                        targetRootPlistSha!,
                        targetDaemonPlistSha!,
                        priorRootPlistSha,
                        priorDaemonPlistSha);
                    var regeneratedPlistsForVersion = operation == InstallOperation.Repair ||
                        placedMissingTargetRootPlist || placedMissingTargetDaemonPlist
                        ? target!.Version
                        : null;
                    var deleteJournalAfterProvenance = PersistPendingProvenanceBeforeCommit(
                        committedState,
                        target!,
                        stagedRoot,
                        targetRootPlistSha!,
                        targetDaemonPlistSha!,
                        nextProvenance,
                        pendingRetirement,
                        journalWritten,
                        regeneratedPlistsForVersion,
                        stagedDirs,
                        stagedFiles);
                    if (!journalWritten)
                    {
                        temporaryProvenanceJournalWritten = deleteJournalAfterProvenance;
                        attachedPendingProvenanceToExistingJournal = !deleteJournalAfterProvenance;
                    }

                    if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target!)) != commitRootIdentity)
                    {
                        throw new IOException($"Release directory identity for {target!.Version} changed immediately before committing release state.");
                    }

                    _store.WriteReleaseState(committedState);
                    if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target!)) != commitRootIdentity)
                    {
                        throw new IOException($"Release directory identity for {target!.Version} changed during release state commit.");
                    }

                    committed = true;
                    FinalizePostCommitState(committedState, nextProvenance, pendingRetirement, deleteJournalAfterProvenance);
                    break;
                case InstallStepKind.PruneOldReleases:
                    PruneRecordedReleases(committedState!, externalSource);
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

    private void AddStagingJournalPlanLines(List<string> lines, string? keepCurrent, string? keepPrevious, bool isRepair)
    {
        if (_store.ReadStagingJournal() is not { } journal)
        {
            return;
        }

        if (journal.QuarantineName is not null)
        {
            lines.Add($"Resume cleanup of quarantined release {journal.Version} ({journal.QuarantineName}).");
            return;
        }

        if (journal.StagingName is not null)
        {
            lines.Add($"Clean up interrupted staging directory {journal.StagingName} for release {journal.Version}.");
            return;
        }

        if (string.Equals(journal.Version, keepCurrent, StringComparison.Ordinal) ||
            string.Equals(journal.Version, keepPrevious, StringComparison.Ordinal))
        {
            if (journal.PendingRetirement is { } pending &&
                !string.Equals(pending.Version, keepCurrent, StringComparison.Ordinal) &&
                !string.Equals(pending.Version, keepPrevious, StringComparison.Ordinal))
            {
                lines.Add(isRepair
                    ? $"Prune orphaned release {pending.Version} after successful verification."
                    : $"Reclaim or prune orphaned release {pending.Version} if unreferenced.");
            }

            return;
        }

        lines.Add(isRepair
            ? $"Prune orphaned release {journal.Version} after successful verification."
            : $"Reclaim or prune orphaned release {journal.Version} if unreferenced.");
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Stage inside an exclusively created private 0700 .staging-<id> directory whose birth (device, inode)
    // and empty AllowedDirectories/AllowedFiles lists are initialized in state/staging-journal.json before
    // any payload is created, recording each directory and file identity incrementally immediately before its
    // exclusive RENAME_EXCL publication and removing the empty staging directory if journal creation fails
    // so releases/<version> is never obstructed. Unrecorded preexisting directories at releases/<version> are refused intact.
    private (string StagingName, DirectoryIdentity RootIdentity) PrepareRecordedStagingSlot(
        InstalledRelease target,
        ReleaseState? before,
        string? externalSource)
    {
        var targetDir = _staging.DirectoryOf(target);
        if (externalSource is not null && _system.ExternalPathOverlapsDirectory(targetDir, externalSource))
        {
            throw new IOException("Refusing to reclaim a release directory that overlaps the release source path.");
        }

        // Validate signed payload paths (including dashboard depth limits) before creating any directory.
        _ = ReleaseStaging.ExpectedAllowedFiles(target);
        if (_store.ReadStagingJournal() is { } existingJournal)
        {
            if (before is null)
            {
                EnsureCleanFreshInstall();
            }
            else if (!string.Equals(_system.ReadLink(_layout.CurrentLinkPath), _staging.DirectoryOf(before.Current), StringComparison.Ordinal))
            {
                throw new IOException("The active release links do not match the selected release.");
            }
            else if (_store.ReadReleaseProvenance() is null &&
                (FindDurableSlotIdentity(null, existingJournal, before.Current.Version) is not null ||
                 (before.Previous is not null && FindDurableSlotIdentity(null, existingJournal, before.Previous.Version) is not null)))
            {
                throw new IOException("Cannot discard a staging journal that holds the only recorded identity for a retained release. Run repair first.");
            }

            CleanupRecordedStagingJournal(before?.Current.Version, before?.Previous?.Version, externalSource);
        }

        if (_system.Exists(targetDir))
        {
            throw new IOException(
                "The target release directory already exists and is not recorded as an interrupted SwitchBoard staging. Remove or move it before retrying.");
        }

        if (!_system.Exists(_layout.StateDir))
        {
            RootDirectory(_layout.StateDir, Modes.PrivateDir);
        }

        var stagingName = ".staging-" + Guid.NewGuid().ToString("N");
        var stagingDir = _layout.ReleasesDir + "/" + stagingName;
        var rootIdentity = _system.CreateDirectoryExclusive(stagingDir, Modes.PrivateDir, RootUser, WheelGroup);
        try
        {
            _store.WriteStagingJournal(new(
                1,
                target.Version,
                rootIdentity.Device,
                rootIdentity.Inode,
                [],
                _clock.GetUtcNow(),
                StagingName: stagingName,
                AllowedDirectories: []));
        }
        catch
        {
            try
            {
                _system.DeleteEmptyDirectoryIfIdentityMatches(_layout.ReleasesDir, stagingName, rootIdentity);
            }
            catch (Exception cleanup) when (Expected(cleanup))
            {
            }

            throw;
        }

        return (stagingName, rootIdentity);
    }

    private void AddTrackedOverridePlanLines(List<string> lines, ReleaseState state, bool isRepair)
    {
        var provenance = _store.ReadReleaseProvenance();
        var pending = _store.ReadStagingJournal()?.PendingProvenance;
        var pendingOverride = provenance?.PendingOverride ?? pending?.PendingOverride;
        var seenCurrent = new HashSet<string>(StringComparer.Ordinal);
        if ((FindProvenanceSlot(provenance, state.Current.Version) ??
             FindProvenanceSlot(pending, state.Current.Version)) is { } currentSlot)
        {
            AddSlotTrackedOverridePlanLines(lines, state.Current, currentSlot, seenCurrent);
        }

        AddPendingOverridePlanLine(lines, state.Current, pendingOverride, seenCurrent, isPrevious: false, isRepair);

        if (state.Previous is { } prev)
        {
            var seenPrev = new HashSet<string>(StringComparer.Ordinal);
            if ((FindProvenanceSlot(provenance, prev.Version) ??
                 FindProvenanceSlot(pending, prev.Version)) is { } prevSlot)
            {
                AddSlotTrackedOverridePlanLines(lines, prev, prevSlot, seenPrev);
            }

            AddPendingOverridePlanLine(lines, prev, pendingOverride, seenPrev, isPrevious: true, isRepair);
        }
    }

    private static void AddSlotTrackedOverridePlanLines(
        List<string> lines,
        InstalledRelease release,
        ReleaseSlotProvenance slot,
        HashSet<string> seen)
    {
        if (slot.TrackedOverrideSha256s is not { Count: > 0 } tracked)
        {
            return;
        }

        var activePin = release.Engine.Source == EngineBinarySource.AdminOverride
            ? release.Engine.PinnedSha256Hex
            : null;
        foreach (var sha in tracked)
        {
            if (!string.Equals(sha, activePin, StringComparison.Ordinal) && seen.Add(sha))
            {
                lines.Add($"Clean up abandoned engine override {sha} in release {release.Version} after verification.");
            }
        }
    }

    private static void AddPendingOverridePlanLine(
        List<string> lines,
        InstalledRelease release,
        PendingEngineOverride? pending,
        HashSet<string> seen,
        bool isPrevious,
        bool isRepair)
    {
        if (pending is null || !string.Equals(pending.Version, release.Version, StringComparison.Ordinal))
        {
            return;
        }

        var activePin = release.Engine.Source == EngineBinarySource.AdminOverride
            ? release.Engine.PinnedSha256Hex
            : null;
        if (!string.Equals(pending.Sha256Hex, activePin, StringComparison.Ordinal) && seen.Add(pending.Sha256Hex))
        {
            var timing = isPrevious && !isRepair ? "during provenance reconciliation." : "after verification.";
            lines.Add($"Clean up abandoned engine override {pending.Sha256Hex} in release {release.Version} {timing}");
        }
    }

    private ReleaseProvenance? ReconcileProvenanceFromJournal(
        ReleaseState activeState,
        ReleaseProvenance? provenance,
        StagingJournal? journal,
        bool isRepair)
    {
        var pendingMatchesActive = journal?.PendingProvenance is { } pending &&
            string.Equals(pending.Current.Version, activeState.Current.Version, StringComparison.Ordinal) &&
            string.Equals(pending.Previous?.Version ?? pending.AbsentPreviousVersion, activeState.Previous?.Version, StringComparison.Ordinal);
        var allowPendingCurrentDigestSupersede = pendingMatchesActive &&
            journal?.RegeneratedPlistsForVersion is { } regenForCurrent &&
            string.Equals(regenForCurrent, activeState.Current.Version, StringComparison.Ordinal);
        var allowPendingPreviousDigestSupersede = !pendingMatchesActive &&
            activeState.Previous is not null &&
            journal?.RegeneratedPlistsForVersion is { } regenForPrev &&
            string.Equals(regenForPrev, activeState.Previous.Version, StringComparison.Ordinal);

        // Validate durable identity, presence/absence, and digest consistency across existing provenance
        // and journal records before promoting or materializing anything.
        var durableCurrent = FindDurableSlotIdentity(
            provenance,
            journal,
            activeState.Current.Version,
            allowPendingDigestSupersede: allowPendingCurrentDigestSupersede);
        var durablePrevious = activeState.Previous is { } activePrev
            ? FindDurableSlotIdentity(
                provenance,
                journal,
                activePrev.Version,
                allowPendingDigestSupersede: allowPendingPreviousDigestSupersede)
            : null;
        if (provenance is not null)
        {
            if (!string.Equals(provenance.Current.Version, activeState.Current.Version, StringComparison.Ordinal) &&
                !string.Equals(provenance.Current.Version, activeState.Previous?.Version, StringComparison.Ordinal))
            {
                _ = FindDurableSlotIdentity(provenance, journal, provenance.Current.Version);
            }

            if (provenance.Previous is { } oldPrev &&
                !string.Equals(oldPrev.Version, activeState.Current.Version, StringComparison.Ordinal) &&
                !string.Equals(oldPrev.Version, activeState.Previous?.Version, StringComparison.Ordinal))
            {
                _ = FindDurableSlotIdentity(provenance, journal, oldPrev.Version);
            }

            if (provenance.AbsentPreviousVersion is { } absentPrev &&
                !string.Equals(absentPrev, activeState.Current.Version, StringComparison.Ordinal) &&
                !string.Equals(absentPrev, activeState.Previous?.Version, StringComparison.Ordinal))
            {
                _ = FindDurableSlotIdentity(provenance, journal, absentPrev);
            }
        }

        if (pendingMatchesActive && journal?.PendingProvenance is { } matchedPending)
        {
            // Preserve any newer TrackedOverrideSha256s and PendingOverride recorded in release-provenance.json
            // (or carried in matchedPending) so a stale pending release journal can never erase engine override tracking.
            var preservedPendingOverride = PreserveApplicablePendingOverride(
                provenance?.PendingOverride ?? matchedPending.PendingOverride,
                activeState);
            var promoted = matchedPending with
            {
                Current = matchedPending.Current with
                {
                    TrackedOverrideSha256s = durableCurrent?.TrackedOverrideSha256s,
                },
                Previous = matchedPending.Previous is { } mp
                    ? mp with { TrackedOverrideSha256s = durablePrevious?.TrackedOverrideSha256s }
                    : null,
                PendingRegeneration = null,
                PendingOverride = preservedPendingOverride,
            };
            if (provenance != promoted)
            {
                _store.WriteReleaseProvenance(promoted);
            }

            var clearObsoleteRetirement = IsObsoletePendingRetirement(journal.PendingRetirement, activeState, promoted);
            if (journal.PendingProvenance is not null || journal.RegeneratedPlistsForVersion is not null || clearObsoleteRetirement)
            {
                _store.WriteStagingJournal(journal with
                {
                    PendingRetirement = clearObsoleteRetirement ? null : journal.PendingRetirement,
                    PendingProvenance = null,
                    RegeneratedPlistsForVersion = null,
                });
            }

            return FinalizePendingOverride(activeState, promoted, isRepair);
        }

        // Preserve durable legacy identities carried in an uncommitted journal (such as PendingProvenance +
        // PendingRetirement from an interrupted pre-commit upgrade) into release-provenance.json before any
        // subsequent step can consume or clear staging-journal.json.
        if (provenance is null && journal is not null && durableCurrent is { } cur)
        {
            var currentSlot = new ReleaseSlotProvenance(
                activeState.Current.Version,
                cur.RootIdentity.Device,
                cur.RootIdentity.Inode,
                cur.RootPlistSha256,
                cur.DaemonPlistSha256,
                cur.TrackedOverrideSha256s);
            var materializedPendingOverride = PreserveApplicablePendingOverride(journal.PendingProvenance?.PendingOverride, activeState);
            ReleaseProvenance? materialized = null;
            if (activeState.Previous is null)
            {
                materialized = new ReleaseProvenance(1, currentSlot, null, PendingOverride: materializedPendingOverride);
            }
            else if (durablePrevious is { } prev)
            {
                var previousSlot = new ReleaseSlotProvenance(
                    activeState.Previous.Version,
                    prev.RootIdentity.Device,
                    prev.RootIdentity.Inode,
                    prev.RootPlistSha256,
                    prev.DaemonPlistSha256,
                    prev.TrackedOverrideSha256s);
                materialized = new ReleaseProvenance(1, currentSlot, previousSlot, PendingOverride: materializedPendingOverride);
            }
            else if (string.Equals(journal.PendingProvenance?.AbsentPreviousVersion, activeState.Previous.Version, StringComparison.Ordinal))
            {
                materialized = new ReleaseProvenance(1, currentSlot, null, activeState.Previous.Version, PendingOverride: materializedPendingOverride);
            }

            if (materialized is not null)
            {
                _store.WriteReleaseProvenance(materialized);
                ClearObsoleteJournalMetadata(journal, activeState, materialized);
                return FinalizePendingOverride(activeState, materialized, isRepair);
            }
        }

        if (provenance is null)
        {
            return null;
        }

        // First reconcile any interrupted PendingRegeneration (such as an uncommitted retained-release reuse
        // that placed a previously absent plist, or an interrupted repair) BEFORE clearing obsolete journal
        // metadata so failures leave all recovery records intact.
        var reconciledProvenance = ReconcilePendingRegeneration(activeState, provenance, journal, isRepair);

        reconciledProvenance = FinalizePendingOverride(activeState, reconciledProvenance, isRepair);

        // Clear any obsolete uncommitted PendingProvenance or obsolete PendingRetirement on a journal once
        // release-provenance.json matches activeState, preserving staging/quarantine and genuinely pending
        // retirement records intact.
        if (_store.ReadStagingJournal() is { } currentJournal && !pendingMatchesActive)
        {
            ClearObsoleteJournalMetadata(currentJournal, activeState, reconciledProvenance);
        }

        return reconciledProvenance;
    }

    private ReleaseProvenance FinalizePendingOverride(
        ReleaseState activeState,
        ReleaseProvenance provenance,
        bool isRepair)
    {
        if (provenance.PendingOverride is not { } activePending)
        {
            return provenance;
        }

        if (PreserveApplicablePendingOverride(activePending, activeState) is null)
        {
            var cleared = provenance with { PendingOverride = null };
            _store.WriteReleaseProvenance(cleared);
            return cleared;
        }

        if (!isRepair && activeState.Previous is { } prevForOverride &&
            string.Equals(activePending.Version, prevForOverride.Version, StringComparison.Ordinal))
        {
            return ReconcilePendingOverride(activeState, provenance);
        }

        return provenance;
    }

    private static PendingEngineOverride? PreserveApplicablePendingOverride(
        PendingEngineOverride? pending,
        ReleaseState state)
    {
        if (pending is null)
        {
            return null;
        }

        InstalledRelease? matchingRelease = string.Equals(pending.Version, state.Current.Version, StringComparison.Ordinal)
            ? state.Current
            : state.Previous is { } prev && string.Equals(pending.Version, prev.Version, StringComparison.Ordinal)
                ? prev
                : null;
        if (matchingRelease is null)
        {
            return null;
        }

        if (matchingRelease.Engine.Source == EngineBinarySource.AdminOverride &&
            string.Equals(matchingRelease.Engine.PinnedSha256Hex, pending.Sha256Hex, StringComparison.Ordinal))
        {
            // Already committed as the active engine for this slot: never treat as abandoned.
            return null;
        }

        return pending;
    }

    private static bool IsObsoletePendingRetirement(
        RetiredReleaseRecord? pending,
        ReleaseState activeState,
        ReleaseProvenance provenance) =>
        pending is not null &&
        ((string.Equals(pending.Version, activeState.Current.Version, StringComparison.Ordinal) &&
          FindProvenanceSlot(provenance, activeState.Current.Version) is not null) ||
         (activeState.Previous is { } prev &&
          string.Equals(pending.Version, prev.Version, StringComparison.Ordinal) &&
          (FindProvenanceSlot(provenance, prev.Version) is not null ||
           string.Equals(provenance.AbsentPreviousVersion, prev.Version, StringComparison.Ordinal))));

    private void ClearObsoleteJournalMetadata(
        StagingJournal journal,
        ReleaseState activeState,
        ReleaseProvenance provenance)
    {
        var clearPending = journal.PendingProvenance is not null || journal.RegeneratedPlistsForVersion is not null;
        var clearObsoleteRetirement = IsObsoletePendingRetirement(journal.PendingRetirement, activeState, provenance);
        if (!clearPending && !clearObsoleteRetirement)
        {
            return;
        }

        if (activeState.Previous is { } activePrevious &&
            string.Equals(journal.Version, activePrevious.Version, StringComparison.Ordinal) &&
            journal.QuarantineName is null && journal.StagingName is null &&
            (journal.PendingRetirement is null || clearObsoleteRetirement))
        {
            _store.DeleteStagingJournal();
            return;
        }

        _store.WriteStagingJournal(journal with
        {
            PendingRetirement = clearObsoleteRetirement ? null : journal.PendingRetirement,
            PendingProvenance = null,
            RegeneratedPlistsForVersion = null,
        });
    }

    private ReleaseProvenance ReconcilePendingRegeneration(
        ReleaseState activeState,
        ReleaseProvenance provenance,
        StagingJournal? journal,
        bool isRepair)
    {
        if (provenance.PendingRegeneration is not { } regen)
        {
            return provenance;
        }

        // Interrupted incomplete retained-release reuse: remove only the absent plist(s) created by this
        // installer (verifying directory identity, exclusive file (device, inode), mode, and exact rendered
        // digest so competing byte-identical files are never deleted) and clear PendingRegeneration.
        if (activeState.Previous is { } prev && provenance.Previous is { } prevSlot &&
            string.Equals(regen.Version, prev.Version, StringComparison.Ordinal))
        {
            if (regen.RootWasAbsent && regen.ExpectedRootPlistSha256Hex is not null)
            {
                _system.DeleteVerifiedReleaseFile(
                    _layout.ReleasesDir,
                    prev.Version,
                    prevSlot.RootIdentity,
                    "launchd",
                    LaunchdJobRenderer.RootLabel + ".plist",
                    regen.ExpectedRootPlistSha256Hex,
                    expectedFileIdentity: regen.ExpectedRootFileIdentity,
                    skipIfFileIdentityDiffers: true);
            }

            if (regen.DaemonWasAbsent && regen.ExpectedDaemonPlistSha256Hex is not null)
            {
                _system.DeleteVerifiedReleaseFile(
                    _layout.ReleasesDir,
                    prev.Version,
                    prevSlot.RootIdentity,
                    "launchd",
                    LaunchdJobRenderer.DaemonLabel + ".plist",
                    regen.ExpectedDaemonPlistSha256Hex,
                    expectedFileIdentity: regen.ExpectedDaemonFileIdentity,
                    skipIfFileIdentityDiffers: true);
            }

            var cleared = provenance with { PendingRegeneration = null };
            _store.WriteReleaseProvenance(cleared);
            return cleared;
        }

        // Interrupted same-version Repair: if running a non-repair operation, adopt the rendered digests
        // only when both saved plists (verified via root identity, private launchd dir, mode, link count,
        // and digest) and both live plists already match the exact rendered digests recorded before repair
        // started; keep matching journals crash-consistent across the adoption boundary; otherwise fail
        // closed until Repair completes.
        if (string.Equals(regen.Version, activeState.Current.Version, StringComparison.Ordinal))
        {
            if (isRepair)
            {
                return provenance;
            }

            if (regen.ExpectedRootPlistSha256Hex is { } expectedRoot &&
                regen.ExpectedDaemonPlistSha256Hex is { } expectedDaemon)
            {
                var converged = false;
                try
                {
                    if (_system.VerifyExistingReleaseFile(
                            _layout.ReleasesDir,
                            activeState.Current.Version,
                            provenance.Current.RootIdentity,
                            "launchd",
                            LaunchdJobRenderer.RootLabel + ".plist",
                            expectedRoot) &&
                        _system.VerifyExistingReleaseFile(
                            _layout.ReleasesDir,
                            activeState.Current.Version,
                            provenance.Current.RootIdentity,
                            "launchd",
                            LaunchdJobRenderer.DaemonLabel + ".plist",
                            expectedDaemon))
                    {
                        var (matchedRoot, matchedDaemon) = _jobs.TryVerifyInstalledPlistsMatchSaved(activeState.Current);
                        converged = string.Equals(matchedRoot, expectedRoot, StringComparison.Ordinal) &&
                            string.Equals(matchedDaemon, expectedDaemon, StringComparison.Ordinal);
                    }
                }
                catch (Exception ex) when (Expected(ex))
                {
                    converged = false;
                }

                if (converged)
                {
                    var reconciled = provenance with
                    {
                        Current = provenance.Current with
                        {
                            RootPlistSha256Hex = expectedRoot,
                            DaemonPlistSha256Hex = expectedDaemon,
                        },
                        PendingRegeneration = null,
                    };
                    var sameVersionJournal = journal is not null &&
                        string.Equals(journal.Version, activeState.Current.Version, StringComparison.Ordinal) &&
                        journal.QuarantineName is null && journal.StagingName is null;
                    var clearObsoleteRetirement = journal is not null &&
                        IsObsoletePendingRetirement(journal.PendingRetirement, activeState, reconciled);
                    if (sameVersionJournal)
                    {
                        _store.WriteStagingJournal(journal! with
                        {
                            AllowedFiles = MergeRegeneratedAllowedFiles(
                                journal!.AllowedFiles,
                                activeState.Current,
                                expectedRoot,
                                expectedDaemon,
                                reconciled.Current.TrackedOverrideSha256s),
                            PendingRetirement = clearObsoleteRetirement ? null : journal!.PendingRetirement,
                            PendingProvenance = reconciled,
                            RegeneratedPlistsForVersion = activeState.Current.Version,
                        });
                    }
                    else if (journal is not null &&
                        (clearObsoleteRetirement || journal.PendingProvenance is not null || journal.RegeneratedPlistsForVersion is not null))
                    {
                        _store.WriteStagingJournal(journal with
                        {
                            PendingRetirement = clearObsoleteRetirement ? null : journal.PendingRetirement,
                            PendingProvenance = null,
                            RegeneratedPlistsForVersion = null,
                        });
                    }

                    _store.WriteReleaseProvenance(reconciled);
                    if (sameVersionJournal && _store.ReadStagingJournal() is { } refreshed)
                    {
                        _store.WriteStagingJournal(refreshed with
                        {
                            PendingProvenance = null,
                            RegeneratedPlistsForVersion = null,
                        });
                    }

                    return reconciled;
                }
            }

            throw new IOException($"A previous launchd plist regeneration for release {regen.Version} was interrupted. Run repair first.");
        }

        return provenance;
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Migrate a legacy pre-provenance installation into installer-private state/release-provenance.json
    // ONCE before any staging, cutover, or journal mutation, capturing both Current and Previous directory
    // identities, verified live==saved Current plist digests (recording null for missing or drifted Current
    // plists during repair rather than making unverified saved bytes authoritative), observed Previous saved
    // plist digests (null for explicitly absent legacy Previous plists), or explicit AbsentPreviousVersion
    // so failed or compensated cutovers can never lose legacy evidence.
    private ReleaseProvenance EnsureLegacyProvenancePersisted(
        ReleaseState activeState,
        StagingJournal? initialJournal,
        bool isRepair)
    {
        if (_store.ReadReleaseProvenance() is { } existing)
        {
            return existing;
        }

        var durableCurrent = FindDurableSlotIdentity(null, initialJournal, activeState.Current.Version);
        ReleaseSlotProvenance currentSlot;
        if (durableCurrent is { } dc)
        {
            if (!isRepair && (dc.RootPlistSha256 is null || dc.DaemonPlistSha256 is null))
            {
                throw new IOException($"Incomplete recorded launchd plist digests for active release {activeState.Current.Version}. Run repair first.");
            }

            currentSlot = new(
                activeState.Current.Version,
                dc.RootIdentity.Device,
                dc.RootIdentity.Inode,
                dc.RootPlistSha256,
                dc.DaemonPlistSha256,
                dc.TrackedOverrideSha256s);
        }
        else
        {
            var currentId = _system.ReadDirectoryIdentity(_staging.DirectoryOf(activeState.Current))
                ?? throw new IOException($"Missing active release directory for {activeState.Current.Version}.");
            string? curRootSha;
            string? curDaemonSha;
            if (isRepair)
            {
                // Never treat unverified or drifted saved Current bytes as authoritative during legacy repair:
                // only record a digest when live and saved already match; leave missing or drifted plists null
                // until repair regenerates them from the renderer.
                (curRootSha, curDaemonSha) = _jobs.TryVerifyInstalledPlistsMatchSaved(activeState.Current);
            }
            else
            {
                (curRootSha, curDaemonSha) = _jobs.VerifyInstalledPlistsMatchSaved(activeState.Current);
            }

            currentSlot = new(
                activeState.Current.Version,
                currentId.Device,
                currentId.Inode,
                curRootSha,
                curDaemonSha);
        }

        ReleaseSlotProvenance? previousSlot = null;
        string? absentPreviousVersion = null;
        if (activeState.Previous is { } prev)
        {
            var durablePrev = FindDurableSlotIdentity(null, initialJournal, prev.Version);
            if (durablePrev is { } dp)
            {
                previousSlot = new(
                    prev.Version,
                    dp.RootIdentity.Device,
                    dp.RootIdentity.Inode,
                    dp.RootPlistSha256,
                    dp.DaemonPlistSha256,
                    dp.TrackedOverrideSha256s);
            }
            else if (string.Equals(initialJournal?.PendingProvenance?.AbsentPreviousVersion, prev.Version, StringComparison.Ordinal))
            {
                absentPreviousVersion = prev.Version;
            }
            else if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(prev)) is { } prevId)
            {
                var (prevRootSha, prevDaemonSha) = TryReadSavedPlistDigests(prev);
                previousSlot = new(prev.Version, prevId.Device, prevId.Inode, prevRootSha, prevDaemonSha);
            }
            else
            {
                absentPreviousVersion = prev.Version;
            }
        }

        var migrated = new ReleaseProvenance(1, currentSlot, previousSlot, absentPreviousVersion);
        _store.WriteReleaseProvenance(migrated);
        return migrated;
    }

    private bool EnsureRetainedProvenanceSafeBeforeJournalClear(ReleaseState activeState)
    {
        if (_store.ReadReleaseProvenance() is not null)
        {
            return true;
        }

        var currentJournal = _store.ReadStagingJournal();
        if (currentJournal is null)
        {
            return true;
        }

        if (ReconcileProvenanceFromJournal(activeState, null, currentJournal, isRepair: false) is not null)
        {
            return true;
        }

        var holdsRetainedEvidence = FindDurableSlotIdentity(null, currentJournal, activeState.Current.Version) is not null ||
            (activeState.Previous is not null &&
             (FindDurableSlotIdentity(null, currentJournal, activeState.Previous.Version) is not null ||
              string.Equals(currentJournal.PendingProvenance?.AbsentPreviousVersion, activeState.Previous.Version, StringComparison.Ordinal)));
        return !holdsRetainedEvidence;
    }

    private (string? RootPlistSha256, string? DaemonPlistSha256) TryReadSavedPlistDigests(InstalledRelease release)
    {
        var launchdDir = _staging.DirectoryOf(release) + "/launchd/";
        var rootPath = launchdDir + LaunchdJobRenderer.RootLabel + ".plist";
        var daemonPath = launchdDir + LaunchdJobRenderer.DaemonLabel + ".plist";
        var rootSha = _system.Exists(rootPath) ? ReleaseStaging.Hash(_system.ReadFileBounded(rootPath, 65536)) : null;
        var daemonSha = _system.Exists(daemonPath) ? ReleaseStaging.Hash(_system.ReadFileBounded(daemonPath, 65536)) : null;
        return (rootSha, daemonSha);
    }

    private static string? FindAllowedPlistDigest(IReadOnlyList<RecordedAllowedFile> allowedFiles, string label)
    {
        var relativePath = "launchd/" + label + ".plist";
        foreach (var entry in allowedFiles)
        {
            if (string.Equals(entry.RelativePath, relativePath, StringComparison.Ordinal))
            {
                return entry.Sha256Hex;
            }
        }

        return null;
    }

    private static (DirectoryIdentity RootIdentity, string? RootPlistSha256, string? DaemonPlistSha256, IReadOnlyList<string>? TrackedOverrideSha256s)? FindDurableSlotIdentity(
        ReleaseProvenance? beforeProvenance,
        StagingJournal? initialJournal,
        string version,
        bool allowPendingDigestSupersede = false)
    {
        var recordedAbsent = string.Equals(beforeProvenance?.AbsentPreviousVersion, version, StringComparison.Ordinal) ||
            string.Equals(initialJournal?.PendingProvenance?.AbsentPreviousVersion, version, StringComparison.Ordinal);
        DirectoryIdentity? resolvedId = null;
        string? rootPlistSha = null;
        string? daemonPlistSha = null;
        IReadOnlyList<string>? trackedOverrides = null;

        void Merge(
            DirectoryIdentity candidateId,
            string? candidateRootSha,
            string? candidateDaemonSha,
            IReadOnlyList<string>? candidateTrackedOverrides = null,
            bool allowDigestSupersede = false,
            bool checkDigests = true)
        {
            if (recordedAbsent)
            {
                throw new IOException($"Conflicting presence and absence records for release {version}.");
            }

            if (candidateTrackedOverrides is { Count: > 0 })
            {
                trackedOverrides = MergeTrackedOverrideLists(trackedOverrides, candidateTrackedOverrides);
            }

            if (resolvedId is { } existing)
            {
                if (existing != candidateId)
                {
                    throw new IOException($"Conflicting recorded directory identities for release {version}.");
                }

                if (!checkDigests)
                {
                    return;
                }

                if (!string.Equals(rootPlistSha, candidateRootSha, StringComparison.Ordinal))
                {
                    if (!allowDigestSupersede)
                    {
                        throw new IOException($"Conflicting recorded root launchd plist digests for release {version}.");
                    }

                    rootPlistSha = candidateRootSha;
                }

                if (!string.Equals(daemonPlistSha, candidateDaemonSha, StringComparison.Ordinal))
                {
                    if (!allowDigestSupersede)
                    {
                        throw new IOException($"Conflicting recorded daemon launchd plist digests for release {version}.");
                    }

                    daemonPlistSha = candidateDaemonSha;
                }

                return;
            }

            resolvedId = candidateId;
            rootPlistSha = candidateRootSha;
            daemonPlistSha = candidateDaemonSha;
        }

        if (FindProvenanceSlot(beforeProvenance, version) is { } provSlot)
        {
            Merge(provSlot.RootIdentity, provSlot.RootPlistSha256Hex, provSlot.DaemonPlistSha256Hex, provSlot.TrackedOverrideSha256s);
        }

        if (FindProvenanceSlot(initialJournal?.PendingProvenance, version) is { } pendingSlot)
        {
            Merge(
                pendingSlot.RootIdentity,
                pendingSlot.RootPlistSha256Hex,
                pendingSlot.DaemonPlistSha256Hex,
                pendingSlot.TrackedOverrideSha256s,
                allowDigestSupersede: allowPendingDigestSupersede);
        }

        if (initialJournal is not null && string.Equals(initialJournal.Version, version, StringComparison.Ordinal))
        {
            Merge(
                initialJournal.RootIdentity,
                FindAllowedPlistDigest(initialJournal.AllowedFiles, LaunchdJobRenderer.RootLabel),
                FindAllowedPlistDigest(initialJournal.AllowedFiles, LaunchdJobRenderer.DaemonLabel),
                checkDigests: !allowPendingDigestSupersede);
        }

        if (initialJournal?.PendingRetirement is { } pendingRetirement &&
            string.Equals(pendingRetirement.Version, version, StringComparison.Ordinal))
        {
            Merge(
                pendingRetirement.RootIdentity,
                FindAllowedPlistDigest(pendingRetirement.AllowedFiles, LaunchdJobRenderer.RootLabel),
                FindAllowedPlistDigest(pendingRetirement.AllowedFiles, LaunchdJobRenderer.DaemonLabel));
        }

        return resolvedId is { } id ? (id, rootPlistSha, daemonPlistSha, trackedOverrides) : null;
    }

    private static IReadOnlyList<string>? MergeTrackedOverrideLists(IReadOnlyList<string>? existing, IReadOnlyList<string>? added)
    {
        if (existing is null or { Count: 0 })
        {
            return added is null or { Count: 0 } ? null : added;
        }

        if (added is null or { Count: 0 })
        {
            return existing;
        }

        var merged = new List<string>(existing);
        var seen = new HashSet<string>(existing, StringComparer.Ordinal);
        foreach (var sha in added)
        {
            if (seen.Add(sha))
            {
                merged.Add(sha);
            }
        }

        return merged;
    }

    private RetiredReleaseRecord? BuildPendingRetirement(
        ReleaseState committed,
        InstalledRelease? retiredPrevious,
        ReleaseProvenance? beforeProvenance,
        StagingJournal? initialJournal)
    {
        if (retiredPrevious is null ||
            string.Equals(retiredPrevious.Version, committed.Current.Version, StringComparison.Ordinal) ||
            string.Equals(retiredPrevious.Version, committed.Previous?.Version, StringComparison.Ordinal))
        {
            return null;
        }

        if (FindDurableSlotIdentity(beforeProvenance, initialJournal, retiredPrevious.Version) is { } durable)
        {
            return new(
                retiredPrevious.Version,
                durable.RootIdentity.Device,
                durable.RootIdentity.Inode,
                ReleaseStaging.ExpectedAllowedFiles(
                    retiredPrevious,
                    durable.RootPlistSha256,
                    durable.DaemonPlistSha256,
                    durable.TrackedOverrideSha256s),
                RequireSignedCorePayload: true);
        }

        if (string.Equals(beforeProvenance?.AbsentPreviousVersion, retiredPrevious.Version, StringComparison.Ordinal) ||
            string.Equals(initialJournal?.PendingProvenance?.AbsentPreviousVersion, retiredPrevious.Version, StringComparison.Ordinal))
        {
            // Confirmed absent when provenance tracking began: never claim deletion authority over a later occupant.
            return null;
        }

        if (beforeProvenance is not null)
        {
            throw new IOException($"Refusing to retire release {retiredPrevious.Version} without recorded installer provenance.");
        }

        var retiredDir = _staging.DirectoryOf(retiredPrevious);
        if (_system.ReadDirectoryIdentity(retiredDir) is not { } retiredId)
        {
            return null;
        }

        var (retiredRootSha, retiredDaemonSha) = TryReadSavedPlistDigests(retiredPrevious);
        return new(
            retiredPrevious.Version,
            retiredId.Device,
            retiredId.Inode,
            ReleaseStaging.ExpectedAllowedFiles(retiredPrevious, retiredRootSha, retiredDaemonSha),
            RequireSignedCorePayload: true);
    }

    private ReleaseProvenance BuildNextProvenance(
        InstallOperation operation,
        ReleaseState committed,
        ReleaseProvenance? beforeProvenance,
        StagingJournal? initialJournal,
        DirectoryIdentity? stagedRoot,
        string targetRootPlistSha,
        string targetDaemonPlistSha,
        string? priorRootPlistSha,
        string? priorDaemonPlistSha)
    {
        var durableCurrent = stagedRoot is null
            ? FindDurableSlotIdentity(beforeProvenance, initialJournal, committed.Current.Version)
            : null;
        var currentId = stagedRoot
            ?? durableCurrent?.RootIdentity
            ?? (beforeProvenance is null
                ? _system.ReadDirectoryIdentity(_staging.DirectoryOf(committed.Current))
                : null)
            ?? throw new IOException($"Missing recorded provenance for active release {committed.Current.Version}.");
        var currentSlot = new ReleaseSlotProvenance(
            committed.Current.Version,
            currentId.Device,
            currentId.Inode,
            targetRootPlistSha,
            targetDaemonPlistSha,
            durableCurrent?.TrackedOverrideSha256s);

        ReleaseSlotProvenance? previousSlot = null;
        string? absentPreviousVersion = null;
        if (committed.Previous is { } prev)
        {
            var recordedAbsent = string.Equals(beforeProvenance?.AbsentPreviousVersion, prev.Version, StringComparison.Ordinal) ||
                string.Equals(initialJournal?.PendingProvenance?.AbsentPreviousVersion, prev.Version, StringComparison.Ordinal);
            if (recordedAbsent)
            {
                absentPreviousVersion = prev.Version;
            }
            else
            {
                var durablePrev = FindDurableSlotIdentity(beforeProvenance, initialJournal, prev.Version);
                var prevId = durablePrev?.RootIdentity
                    ?? (beforeProvenance is null
                        ? _system.ReadDirectoryIdentity(_staging.DirectoryOf(prev))
                        : null);
                if (prevId is { } id)
                {
                    string? prevRootSha;
                    string? prevDaemonSha;
                    if (operation is InstallOperation.Upgrade or InstallOperation.Rollback &&
                        priorRootPlistSha is not null && priorDaemonPlistSha is not null)
                    {
                        prevRootSha = priorRootPlistSha;
                        prevDaemonSha = priorDaemonPlistSha;
                    }
                    else if (durablePrev is { } dp)
                    {
                        prevRootSha = dp.RootPlistSha256;
                        prevDaemonSha = dp.DaemonPlistSha256;
                    }
                    else
                    {
                        (prevRootSha, prevDaemonSha) = TryReadSavedPlistDigests(prev);
                    }

                    previousSlot = new ReleaseSlotProvenance(
                        prev.Version,
                        id.Device,
                        id.Inode,
                        prevRootSha,
                        prevDaemonSha,
                        durablePrev?.TrackedOverrideSha256s);
                }
                else if (beforeProvenance is null)
                {
                    absentPreviousVersion = prev.Version;
                }
                else
                {
                    throw new IOException($"Missing recorded provenance for retained release {prev.Version}.");
                }
            }
        }

        var preservedPendingOverride = PreserveApplicablePendingOverride(beforeProvenance?.PendingOverride, committed);
        return new(1, currentSlot, previousSlot, absentPreviousVersion, PendingOverride: preservedPendingOverride);
    }

    private static IReadOnlyList<RecordedAllowedFile> MergeRegeneratedAllowedFiles(
        IReadOnlyList<RecordedAllowedFile> existing,
        InstalledRelease release,
        string? rootPlistSha256Hex,
        string? daemonPlistSha256Hex,
        IReadOnlyList<string>? trackedOverrideSha256s)
    {
        var existingIdentities = new Dictionary<string, (int? Device, ulong? Inode)>(StringComparer.Ordinal);
        foreach (var entry in existing)
        {
            if (!entry.RelativePath.StartsWith("launchd/", StringComparison.Ordinal) &&
                entry.ExpectedDevice is not null && entry.ExpectedInode is not null)
            {
                existingIdentities[entry.RelativePath] = (entry.ExpectedDevice, entry.ExpectedInode);
            }
        }

        var expected = ReleaseStaging.ExpectedAllowedFiles(
            release,
            rootPlistSha256Hex,
            daemonPlistSha256Hex,
            trackedOverrideSha256s);
        var merged = new RecordedAllowedFile[expected.Count];
        for (var i = 0; i < expected.Count; i++)
        {
            var item = expected[i];
            merged[i] = existingIdentities.TryGetValue(item.RelativePath, out var id)
                ? item with { ExpectedDevice = id.Device, ExpectedInode = id.Inode }
                : item;
        }

        return merged;
    }

    private bool PersistPendingProvenanceBeforeCommit(
        ReleaseState committed,
        InstalledRelease target,
        DirectoryIdentity? stagedRoot,
        string targetRootPlistSha,
        string targetDaemonPlistSha,
        ReleaseProvenance nextProvenance,
        RetiredReleaseRecord? pendingRetirement,
        bool journalWritten,
        string? regeneratedPlistsForVersion,
        IReadOnlyDictionary<string, DirectoryIdentity> stagedDirs,
        IReadOnlyList<RecordedAllowedFile> stagedFiles)
    {
        if (journalWritten && stagedRoot is { } activeRoot)
        {
            _store.WriteStagingJournal(new(
                1,
                target.Version,
                activeRoot.Device,
                activeRoot.Inode,
                stagedFiles.ToArray(),
                _clock.GetUtcNow(),
                PendingRetirement: pendingRetirement,
                PendingProvenance: nextProvenance,
                RegeneratedPlistsForVersion: regeneratedPlistsForVersion,
                AllowedDirectories: DarwinFiles.CompactDirectoryIdentities(stagedDirs)));
            return true;
        }

        if (_store.ReadStagingJournal() is { } existing)
        {
            var updatedAllowed = string.Equals(existing.Version, target.Version, StringComparison.Ordinal) &&
                existing.QuarantineName is null && existing.StagingName is null
                ? MergeRegeneratedAllowedFiles(
                    existing.AllowedFiles,
                    target,
                    targetRootPlistSha,
                    targetDaemonPlistSha,
                    nextProvenance.Current.TrackedOverrideSha256s)
                : existing.AllowedFiles;
            var clearObsoleteRetirement = IsObsoletePendingRetirement(existing.PendingRetirement, committed, nextProvenance);
            _store.WriteStagingJournal(existing with
            {
                AllowedFiles = updatedAllowed,
                PendingRetirement = clearObsoleteRetirement ? null : existing.PendingRetirement,
                PendingProvenance = nextProvenance,
                RegeneratedPlistsForVersion = regeneratedPlistsForVersion,
            });
            return false;
        }

        _store.WriteStagingJournal(new(
            1,
            target.Version,
            nextProvenance.Current.RootDevice,
            nextProvenance.Current.RootInode,
            ReleaseStaging.ExpectedAllowedFiles(target, targetRootPlistSha, targetDaemonPlistSha, nextProvenance.Current.TrackedOverrideSha256s),
            _clock.GetUtcNow(),
            PendingProvenance: nextProvenance,
            RegeneratedPlistsForVersion: regeneratedPlistsForVersion));
        return true;
    }

    private static ReleaseSlotProvenance? FindProvenanceSlot(ReleaseProvenance? provenance, string version) =>
        provenance is null ? null
        : string.Equals(provenance.Current.Version, version, StringComparison.Ordinal) ? provenance.Current
        : provenance.Previous is { } previous && string.Equals(previous.Version, version, StringComparison.Ordinal) ? previous
        : null;

    private void FinalizePostCommitState(
        ReleaseState committed,
        ReleaseProvenance nextProvenance,
        RetiredReleaseRecord? pendingRetirement,
        bool deleteJournalAfterProvenance)
    {
        var stepDetail = pendingRetirement is null
            ? "post-commit release provenance update failed"
            : $"post-commit release provenance update failed (retired release {pendingRetirement.Version} remains pending cleanup)";
        try
        {
            _store.WriteReleaseProvenance(nextProvenance);
            stepDetail = pendingRetirement is null
                ? "post-commit staging journal cleanup failed"
                : $"retired release {pendingRetirement.Version} could not be recorded for cleanup";
            if (pendingRetirement is not null)
            {
                _store.WriteStagingJournal(new(
                    1,
                    pendingRetirement.Version,
                    pendingRetirement.RootDevice,
                    pendingRetirement.RootInode,
                    pendingRetirement.AllowedFiles,
                    _clock.GetUtcNow(),
                    pendingRetirement.RequireSignedCorePayload));
                return;
            }

            if (deleteJournalAfterProvenance)
            {
                _store.DeleteStagingJournal();
            }
            else if (_store.ReadStagingJournal() is { PendingProvenance: not null } existing)
            {
                _store.WriteStagingJournal(existing with
                {
                    PendingProvenance = null,
                    RegeneratedPlistsForVersion = null,
                });
            }
        }
        catch (Exception ex) when (Expected(ex))
        {
            throw new IOException($"Release {committed.Current.Version} remains committed, but {stepDetail}.", ex);
        }
    }

    private void CleanupRecordedStagingJournal(string? keepCurrent, string? keepPrevious, string? externalSource)
    {
        if (_store.ReadStagingJournal() is not { } journal)
        {
            return;
        }

        var currentLink = _system.ReadLink(_layout.CurrentLinkPath);
        if (journal.QuarantineName is { } quarantine)
        {
            var quarantinePath = _layout.ReleasesDir + "/" + quarantine;
            if (_system.Exists(quarantinePath))
            {
                if (string.Equals(currentLink, quarantinePath, StringComparison.Ordinal))
                {
                    throw new IOException("The quarantined release directory is still referenced by current.");
                }

                _system.QuarantineAndDeleteRecordedRelease(
                    _layout.ReleasesDir,
                    quarantine,
                    quarantine,
                    journal.RootIdentity,
                    journal.AllowedFiles,
                    journal.RequireSignedCorePayload,
                    journal.PinnedInventory,
                    allowedDirectories: journal.AllowedDirectories,
                    allowTempInstallDirs: journal.StagingName is not null);
                FinishOrPromotePendingRetirement(journal, keepCurrent, keepPrevious, externalSource);
                return;
            }
        }

        if (journal.StagingName is { } staging)
        {
            var stagingPath = _layout.ReleasesDir + "/" + staging;
            if (_system.Exists(stagingPath))
            {
                if (string.Equals(currentLink, stagingPath, StringComparison.Ordinal))
                {
                    throw new IOException("The interrupted staging directory is still referenced by current.");
                }

                if (externalSource is not null && _system.ExternalPathOverlapsDirectory(stagingPath, externalSource))
                {
                    throw new IOException("Refusing to prune a staging directory that overlaps the release source path.");
                }

                var stagingQuarantine = journal.QuarantineName ?? ".removing-" + Guid.NewGuid().ToString("N");
                _system.QuarantineAndDeleteRecordedRelease(
                    _layout.ReleasesDir,
                    staging,
                    stagingQuarantine,
                    journal.RootIdentity,
                    journal.AllowedFiles,
                    journal.RequireSignedCorePayload,
                    journal.PinnedInventory,
                    journal.PinnedInventory is null
                        ? (q, pinned) => _store.WriteStagingJournal(journal with
                        {
                            QuarantineName = q,
                            ValidatedDirectories = pinned.Directories,
                            ValidatedFiles = pinned.Files,
                        })
                        : null,
                    journal.AllowedDirectories,
                    allowTempInstallDirs: true);
                FinishOrPromotePendingRetirement(journal, keepCurrent, keepPrevious, externalSource);
                return;
            }
        }

        if (string.Equals(journal.Version, keepCurrent, StringComparison.Ordinal) ||
            string.Equals(journal.Version, keepPrevious, StringComparison.Ordinal))
        {
            FinishOrPromotePendingRetirement(journal, keepCurrent, keepPrevious, externalSource);
            return;
        }

        var recordedDir = _layout.ReleasesDir + "/" + journal.Version;
        if (string.Equals(currentLink, recordedDir, StringComparison.Ordinal))
        {
            throw new IOException("The recorded staging directory is still referenced by current. Run repair first.");
        }

        if (externalSource is not null && _system.ExternalPathOverlapsDirectory(recordedDir, externalSource))
        {
            throw new IOException("Refusing to prune a release directory that overlaps the release source path.");
        }

        var nextQuarantine = journal.QuarantineName ?? ".removing-" + Guid.NewGuid().ToString("N");
        _system.QuarantineAndDeleteRecordedRelease(
            _layout.ReleasesDir,
            journal.Version,
            nextQuarantine,
            journal.RootIdentity,
            journal.AllowedFiles,
            journal.RequireSignedCorePayload,
            journal.PinnedInventory,
            journal.PinnedInventory is null
                ? (q, pinned) => _store.WriteStagingJournal(journal with
                {
                    QuarantineName = q,
                    ValidatedDirectories = pinned.Directories,
                    ValidatedFiles = pinned.Files,
                })
                : null,
            journal.AllowedDirectories);
        FinishOrPromotePendingRetirement(journal, keepCurrent, keepPrevious, externalSource);
    }

    private void FinishOrPromotePendingRetirement(
        StagingJournal journal,
        string? keepCurrent,
        string? keepPrevious,
        string? externalSource)
    {
        if (journal.PendingRetirement is { } pending &&
            !string.Equals(pending.Version, keepCurrent, StringComparison.Ordinal) &&
            !string.Equals(pending.Version, keepPrevious, StringComparison.Ordinal))
        {
            _store.WriteStagingJournal(new(
                1,
                pending.Version,
                pending.RootDevice,
                pending.RootInode,
                pending.AllowedFiles,
                _clock.GetUtcNow(),
                pending.RequireSignedCorePayload));
            CleanupRecordedStagingJournal(keepCurrent, keepPrevious, externalSource);
            return;
        }

        _store.DeleteStagingJournal();
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Prune only installer-recorded releases backed by state/staging-journal.json (failed-staging
    // orphans, interrupted quarantines, and retired Previous releases handed off on commit). Unrecorded
    // entries under releases/ are never scanned or deleted; any post-commit error reports that the
    // committed release remains active.
    private void PruneRecordedReleases(ReleaseState committed, string? externalSource)
    {
        string? candidate = null;
        try
        {
            var active = _store.ReadReleaseState() ?? throw new InvalidDataException("Missing committed release state.");
            var currentDir = _staging.DirectoryOf(active.Current);
            var currentLink = _system.ReadLink(_layout.CurrentLinkPath);
            if (!string.Equals(currentLink, currentDir, StringComparison.Ordinal))
            {
                throw new IOException("The active release link does not match the committed release.");
            }

            if (_store.ReadStagingJournal() is { } journal)
            {
                candidate = (string.Equals(journal.Version, active.Current.Version, StringComparison.Ordinal) ||
                        string.Equals(journal.Version, active.Previous?.Version, StringComparison.Ordinal)) &&
                    journal.PendingRetirement is { } pending
                    ? pending.Version
                    : journal.Version;
                CleanupRecordedStagingJournal(active.Current.Version, active.Previous?.Version, externalSource);
            }

            ReconcileTrackedEngineOverrides(active);
        }
        catch (Exception ex) when (Expected(ex))
        {
            var targetText = candidate is null
                ? "post-commit release cleanup failed"
                : $"orphaned release {candidate} could not be pruned";
            throw new IOException($"Release {committed.Current.Version} remains committed, but {targetText}.", ex);
        }
    }

    private string UnsealReceipt => _layout.StateDir + "/uninstall-unsealed";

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
        DirectoryIdentity expectedRootIdentity)
    {
        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(before.Current)) != expectedRootIdentity)
        {
            throw new IOException($"Release directory identity for {before.Current.Version} no longer matches provenance during rollback.");
        }

        _staging.VerifyInstalled(before.Current);
        _jobs.Stop();
        _store.WriteEngineBinaryState(before.Current.Engine.Validate());
        _jobs.Start(before.Current, expectedRootPlistSha, expectedDaemonPlistSha, expectedRootIdentity);
        VerifyHealth(before.Current);
        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(before.Current)) != expectedRootIdentity)
        {
            throw new IOException($"Release directory identity for {before.Current.Version} changed before rewriting release state during rollback.");
        }

        _store.WriteReleaseState(before);
        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(before.Current)) != expectedRootIdentity)
        {
            throw new IOException($"Release directory identity for {before.Current.Version} changed while rewriting release state during rollback.");
        }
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
            _layout.StagingJournalPath, _layout.ReleaseProvenancePath, UnsealReceipt })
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

        var initialJournal = _store.ReadStagingJournal();
        var provenance = ReconcileProvenanceFromJournal(before, _store.ReadReleaseProvenance(), initialJournal, isRepair: false)
            ?? EnsureLegacyProvenancePersisted(before, initialJournal, isRepair: false);
        var currentDurable = FindDurableSlotIdentity(provenance, _store.ReadStagingJournal(), current.Version)
            ?? throw new IOException($"Missing recorded provenance for active release {current.Version}.");
        if (currentDurable.RootPlistSha256 is null || currentDurable.DaemonPlistSha256 is null)
        {
            throw new IOException($"Incomplete recorded launchd plist digests for active release {current.Version}. Run repair first.");
        }

        if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(current)) != currentDurable.RootIdentity)
        {
            throw new IOException($"Release directory identity for {current.Version} does not match the recorded installer provenance.");
        }

        var currentRootPlistSha = currentDurable.RootPlistSha256;
        var currentDaemonPlistSha = currentDurable.DaemonPlistSha256;
        _jobs.VerifySavedPlistDigests(
            current,
            currentRootPlistSha,
            currentDaemonPlistSha,
            currentDurable.RootIdentity,
            "Saved launchd plist content does not match the recorded release provenance. Run repair first.");
        var engineDirPath = _staging.DirectoryOf(current) + "/engine";
        if (!_system.HasOwnedPrivateDirectory(engineDirPath))
        {
            throw new IOException($"Refusing to change engine for release {current.Version} inside a directory with unexpected ownership or permissions.");
        }

        var engineDirIdentity = _system.ReadDirectoryIdentity(engineDirPath)
            ?? throw new IOException($"Engine directory for release {current.Version} is missing.");

        var target = current with { Engine = EngineBinaryStateDocument.From(engine) };
        var candidate = _staging.EnginePath(target);
        var currentSlot = provenance.Current;
        var reuseVerifiedCandidate = false;
        var reusedFromPendingOverride = false;
        var reusedFromTrackedOverrides = false;
        FileIdentity? placedCandidateId = null;
        byte[]? externalCandidateBytes = null;
        if (path is not null)
        {
            externalCandidateBytes = _system.ReadExternalInputBounded(Path.GetFullPath(path), ReleaseStaging.MaxBinary);
            _staging.VerifyCandidateBytes(externalCandidateBytes, engine.PinnedSha256Hex);

            if (provenance.PendingOverride is { } pendingOverride &&
                string.Equals(pendingOverride.Version, current.Version, StringComparison.Ordinal) &&
                string.Equals(pendingOverride.Sha256Hex, engine.PinnedSha256Hex, StringComparison.Ordinal))
            {
                // Verify an existing pending candidate against its exact exclusive file (device, inode),
                // ownership, permissions, Mach-O header, and digest. A different-inode competing file
                // is never adopted or deleted; a modified own inode is refused intact.
                reuseVerifiedCandidate = _system.VerifyExistingReleaseFile(
                    _layout.ReleasesDir,
                    current.Version,
                    currentDurable.RootIdentity,
                    "engine",
                    "override-" + engine.PinnedSha256Hex,
                    engine.PinnedSha256Hex,
                    expectedFileIdentity: pendingOverride.FileIdentity,
                    skipIfFileIdentityDiffers: true);
                if (reuseVerifiedCandidate)
                {
                    reusedFromPendingOverride = true;
                    placedCandidateId = pendingOverride.FileIdentity;
                }
                else
                {
                    provenance = provenance with { PendingOverride = null };
                    _store.WriteReleaseProvenance(provenance);
                    if (_system.Exists(candidate))
                    {
                        throw new IOException($"Refusing to overwrite an unrecorded file occupying '{Path.GetFileName(candidate)}'.");
                    }
                }
            }
            else if (currentSlot.TrackedOverrideSha256s?.Contains(engine.PinnedSha256Hex, StringComparer.Ordinal) ?? false)
            {
                // Verify an existing previously committed tracked override against identity, mode, header,
                // and digest: reuse if intact, refuse if changed, or drop stale tracking before publishing fresh.
                reuseVerifiedCandidate = _system.VerifyExistingReleaseFile(
                    _layout.ReleasesDir,
                    current.Version,
                    currentDurable.RootIdentity,
                    "engine",
                    "override-" + engine.PinnedSha256Hex,
                    engine.PinnedSha256Hex);
                if (reuseVerifiedCandidate)
                {
                    reusedFromTrackedOverrides = true;
                }
                else
                {
                    provenance = RemoveTrackedOverrideDigest(provenance, current.Version, engine.PinnedSha256Hex, null);
                    currentSlot = provenance.Current;
                }
            }
            else if (_system.Exists(candidate))
            {
                throw new IOException($"Refusing to overwrite an unrecorded file occupying '{Path.GetFileName(candidate)}'.");
            }
        }

        // Reconcile any unrelated abandoned PendingOverride before beginning a new override transition.
        if (provenance.PendingOverride is { } unrelatedPending && !reusedFromPendingOverride)
        {
            provenance = ReconcilePendingOverride(before, provenance);
            currentSlot = provenance.Current;
        }

        if (current.Engine.Source == EngineBinarySource.AdminOverride)
        {
            provenance = provenance with
            {
                Current = currentSlot with
                {
                    TrackedOverrideSha256s = MergeTrackedOverrideLists(currentSlot.TrackedOverrideSha256s, [current.Engine.PinnedSha256Hex]),
                },
            };
            _store.WriteReleaseProvenance(provenance);
            currentSlot = provenance.Current;
        }

        var placedCandidate = false;
        var switched = false;
        var committedEngine = false;
        try
        {
            if (path is not null && !reuseVerifiedCandidate)
            {
                FileIdentity? candidateFileId = null;
                _staging.PublishBinaryExclusively(
                    current.Version,
                    currentDurable.RootIdentity,
                    engineDirIdentity,
                    externalCandidateBytes!,
                    engine.PinnedSha256Hex,
                    beforeExclusiveRename: fileId =>
                    {
                        candidateFileId = fileId;
                        provenance = provenance with
                        {
                            PendingOverride = new(current.Version, engine.PinnedSha256Hex, fileId.Device, fileId.Inode),
                        };
                        _store.WriteReleaseProvenance(provenance);
                    });
                placedCandidate = true;
                placedCandidateId = candidateFileId;
                _staging.VerifyPublishedBinary(candidate, engine.PinnedSha256Hex);
            }

            _staging.VerifyInstalled(target, expectedRootIdentity: currentDurable.RootIdentity);
            var expectedSelectedEngineFileId = placedCandidateId ?? (reusedFromPendingOverride ? provenance.PendingOverride?.FileIdentity : null);
            void VerifyChangedEngineBeforeExec() =>
                _staging.VerifySelectedEngine(target, currentDurable.RootIdentity, engineDirIdentity, expectedSelectedEngineFileId);

            VerifyChangedEngineBeforeExec();
            _system.VerifyEngineConfigOffline(candidate, _layout.ActiveConfigPath, VerifyChangedEngineBeforeExec);
            switched = true;
            _jobs.Stop();
            _store.WriteEngineBinaryState(engine);
            _jobs.Start(target, currentRootPlistSha, currentDaemonPlistSha, currentDurable.RootIdentity);
            VerifyHealth(target);
            if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target)) != currentDurable.RootIdentity)
            {
                throw new IOException($"Release directory identity for {target.Version} changed before committing engine selection.");
            }

            _store.WriteReleaseState(before with { Current = target });
            if (_system.ReadDirectoryIdentity(_staging.DirectoryOf(target)) != currentDurable.RootIdentity)
            {
                throw new IOException($"Release directory identity for {target.Version} changed during engine selection commit.");
            }

            committedEngine = true;
        }
        catch (Exception e) when (Expected(e))
        {
            var restored = !switched;
            if (switched && !committedEngine)
            {
                Restore(before, currentRootPlistSha, currentDaemonPlistSha, currentDurable.RootIdentity);
                restored = true;
            }

            if (!committedEngine && restored && ObservedReleaseStateMatches(before))
            {
                if (path is not null && (placedCandidate || reuseVerifiedCandidate))
                {
                    _system.DeleteVerifiedReleaseFile(
                        _layout.ReleasesDir,
                        current.Version,
                        currentDurable.RootIdentity,
                        "engine",
                        "override-" + engine.PinnedSha256Hex,
                        engine.PinnedSha256Hex,
                        expectedFileIdentity: placedCandidateId,
                        skipIfFileIdentityDiffers: placedCandidateId is not null);
                }

                provenance = ClearPendingAndTrackedOverrideDigests(
                    provenance,
                    current.Version,
                    clearPendingOverride: true,
                    reusedFromTrackedOverrides ? engine.PinnedSha256Hex : null,
                    current.Engine.Source == EngineBinarySource.AdminOverride ? current.Engine.PinnedSha256Hex : null);
            }

            throw;
        }

        try
        {
            if (current.Engine.Source == EngineBinarySource.AdminOverride)
            {
                _system.DeleteVerifiedReleaseFile(
                    _layout.ReleasesDir,
                    current.Version,
                    currentDurable.RootIdentity,
                    "engine",
                    "override-" + current.Engine.PinnedSha256Hex,
                    current.Engine.PinnedSha256Hex);
            }

            provenance = ClearPendingAndTrackedOverrideDigests(
                provenance,
                current.Version,
                clearPendingOverride: true,
                reusedFromTrackedOverrides ? engine.PinnedSha256Hex : null,
                current.Engine.Source == EngineBinarySource.AdminOverride ? current.Engine.PinnedSha256Hex : null);
        }
        catch (Exception ex) when (Expected(ex))
        {
            throw new IOException(
                $"Engine selection {target.Engine.Source} ({target.Engine.PinnedSha256Hex}) remains committed for release {current.Version}, but post-commit engine override cleanup failed (run repair to complete cleanup).",
                ex);
        }
    });

    private void ReconcileTrackedEngineOverrides(ReleaseState activeState)
    {
        if (_store.ReadReleaseProvenance() is not { } provenance)
        {
            return;
        }

        provenance = ReconcilePendingOverride(activeState, provenance);
        var updatedCurrent = ReconcileSlotTrackedOverrides(activeState.Current, provenance.Current);
        var updatedPrevious = activeState.Previous is { } prev && provenance.Previous is { } prevSlot
            ? ReconcileSlotTrackedOverrides(prev, prevSlot)
            : provenance.Previous;
        if (!ReferenceEquals(updatedCurrent, provenance.Current) || !ReferenceEquals(updatedPrevious, provenance.Previous))
        {
            _store.WriteReleaseProvenance(provenance with { Current = updatedCurrent, Previous = updatedPrevious });
        }
    }

    private ReleaseProvenance ReconcilePendingOverride(ReleaseState activeState, ReleaseProvenance provenance)
    {
        if (provenance.PendingOverride is not { } pending)
        {
            return provenance;
        }

        if (PreserveApplicablePendingOverride(pending, activeState) is not null)
        {
            var slot = FindProvenanceSlot(provenance, pending.Version);
            if (slot is not null)
            {
                _system.DeleteVerifiedReleaseFile(
                    _layout.ReleasesDir,
                    slot.Version,
                    slot.RootIdentity,
                    "engine",
                    "override-" + pending.Sha256Hex,
                    pending.Sha256Hex,
                    expectedFileIdentity: pending.FileIdentity,
                    skipIfFileIdentityDiffers: true);
            }
        }

        var cleared = provenance with { PendingOverride = null };
        _store.WriteReleaseProvenance(cleared);
        return cleared;
    }

    private ReleaseSlotProvenance ReconcileSlotTrackedOverrides(InstalledRelease release, ReleaseSlotProvenance slot)
    {
        if (slot.TrackedOverrideSha256s is not { Count: > 0 } tracked)
        {
            return slot;
        }

        var activeOverridePin = release.Engine.Source == EngineBinarySource.AdminOverride
            ? release.Engine.PinnedSha256Hex
            : null;
        var remaining = new List<string>();
        foreach (var sha in tracked)
        {
            if (string.Equals(sha, activeOverridePin, StringComparison.Ordinal))
            {
                continue;
            }

            _system.DeleteVerifiedReleaseFile(
                _layout.ReleasesDir,
                release.Version,
                slot.RootIdentity,
                "engine",
                "override-" + sha,
                sha);
        }

        return slot with { TrackedOverrideSha256s = remaining.Count == 0 ? null : remaining };
    }

    private ReleaseProvenance RemoveTrackedOverrideDigest(
        ReleaseProvenance provenance,
        string version,
        string? firstSha,
        string? secondSha) =>
        ClearPendingAndTrackedOverrideDigests(provenance, version, clearPendingOverride: false, firstSha, secondSha);

    private ReleaseProvenance ClearPendingAndTrackedOverrideDigests(
        ReleaseProvenance provenance,
        string version,
        bool clearPendingOverride,
        string? firstSha,
        string? secondSha)
    {
        var updatedCurrent = provenance.Current;
        var changed = false;
        if (string.Equals(provenance.Current.Version, version, StringComparison.Ordinal) &&
            provenance.Current.TrackedOverrideSha256s is { Count: > 0 } existing)
        {
            var remaining = existing
                .Where(sha => !string.Equals(sha, firstSha, StringComparison.Ordinal) &&
                              !string.Equals(sha, secondSha, StringComparison.Ordinal))
                .ToArray();
            if (remaining.Length != existing.Count)
            {
                updatedCurrent = provenance.Current with { TrackedOverrideSha256s = remaining.Length == 0 ? null : remaining };
                changed = true;
            }
        }

        var updatedPending = clearPendingOverride ? null : provenance.PendingOverride;
        if (updatedPending != provenance.PendingOverride)
        {
            changed = true;
        }

        if (!changed)
        {
            return provenance;
        }

        var updated = provenance with { Current = updatedCurrent, PendingOverride = updatedPending };
        _store.WriteReleaseProvenance(updated);
        return updated;
    }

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
