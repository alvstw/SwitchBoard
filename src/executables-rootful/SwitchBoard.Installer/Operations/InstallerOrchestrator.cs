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

            if (_store.ReadReleaseState()?.Previous is { } old)
            {
                lines.Add($"Prune {old.Version} after successful verification.");
            }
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
        var target = before?.Current;
        long? verifiedSequence = null;
        IReleasePackageReader? verifiedPackage = null;
        var cutover = false;
        var staged = false;
        var newTrust = false;
        var committed = false;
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
                CheckSelection(_store.ReadReleaseState() ?? throw new InvalidDataException());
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
                        Restore(before);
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
            // Delete staged release binaries only after confirming cutover rollback succeeded and `current` no longer references them.
            if (!committed && staged && cutoverRestored)
            {
                try
                {
                    var stagedDir = _staging.DirectoryOf(target!);
                    if (!string.Equals(_system.ReadLink(_layout.CurrentLinkPath), stagedDir, StringComparison.Ordinal))
                    {
                        _system.DeleteDirectoryRecursive(stagedDir);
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
                    (target, verifiedSequence, verifiedPackage) = _staging.Verify(options, before, policy);
                    if (operation == InstallOperation.Install)
                    {
                        policy = DefaultPolicyFor(_system.IsSandbox, _clock.GetUtcNow(), target.ParsedVersion().NaturalChannel);
                    }

                    break;
                case InstallStepKind.StageReleaseAndVerifyEngineBinary:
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

                        _staging.VerifyInstalled(target, requireCurrentCatalog: true);
                    }
                    else
                    {
                        _staging.Stage(options, target!, before?.Current, verifiedPackage);
                        staged = true;
                    }
                    verifiedPackage?.Dispose();
                    verifiedPackage = null;
                    break;
                case InstallStepKind.ValidateActiveConfigWithTargetEngine:
                    try
                    {
                        _system.VerifyEngineConfigOffline(_staging.EnginePath(target!), _layout.ActiveConfigPath);
                    }
                    catch (Exception error) when (Expected(error))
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
                    _jobs.Prepare(before?.Current, target!, restore);
                    cutover = true;
                    if (before is not null)
                    {
                        _jobs.Stop();
                    }

                    _store.WriteEngineBinaryState(target!.Engine.Validate());
                    _jobs.Start(target);
                    break;
                case InstallStepKind.VerifyRootAndDaemonTlsKey:
                case InstallStepKind.VerifyObservedPostState:
                    VerifyHealth(target!);
                    var previous = operation == InstallOperation.Repair ? before?.Previous : before?.Current;
                    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Rolling back a release never rewinds its sequence floor.
                    var nextSequence = MaxSequence(before?.LastManifestSequence, verifiedSequence);
                    _store.WriteReleaseState(new(1, target!, previous, _clock.GetUtcNow(), nextSequence));
                    committed = true;
                    break;
                case InstallStepKind.PruneOldReleases:
                    if (before?.Previous is { } old && old.Version != target!.Version)
                    {
                        _system.DeleteDirectoryRecursive(_staging.DirectoryOf(old));
                    }

                    break;
                case InstallStepKind.UnsealGuardAndRestoreSystemProxy:
                    if (!_system.Exists(UnsealReceipt) || _system.Exists(_layout.RootPlistPath))
                    {
                        _system.RequestRootLocalUnseal(_layout.LocalSocketPath);
                        _system.PlaceFileAtomically(UnsealReceipt, "unsealed"u8, Modes.PrivateFile, RootUser, WheelGroup);
                    }
                    else if (_system.Exists(_layout.SystemProxyJournalPath) ||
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
    });

    private static long? MaxSequence(long? previous, long? verified) =>
        previous is null || verified > previous ? verified : previous;

    private string UnsealReceipt => _layout.StateDir + "/uninstall-unsealed";

    private void CheckSelection(ReleaseState state)
    {
        _jobs.VerifyLinks(state.Current);
        if (_store.ReadEngineBinaryState() != state.Current.Engine.Validate())
        {
            throw new InvalidDataException("Engine selection and release state differ. Run repair.");
        }
    }

    private void Restore(ReleaseState before)
    {
        _staging.VerifyInstalled(before.Current);
        _jobs.Stop();
        _store.WriteEngineBinaryState(before.Current.Engine.Validate());
        _jobs.Start(before.Current);
        VerifyHealth(before.Current);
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
            _layout.SystemProxyJournalPath, _layout.RevisionStatePath, UnsealReceipt })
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

        var target = current with { Engine = EngineBinaryStateDocument.From(engine) };
        var candidate = _staging.EnginePath(target);
        var switched = false;
        try
        {
            if (path is not null)
            {
                _staging.PlaceBinary(candidate, _system.ReadExternalInputBounded(Path.GetFullPath(path), ReleaseStaging.MaxBinary),
                    engine.PinnedSha256Hex);
            }

            _staging.VerifyInstalled(target);
            _system.VerifyEngineConfigOffline(candidate, _layout.ActiveConfigPath);
            switched = true;
            _jobs.Stop();
            _store.WriteEngineBinaryState(engine);
            _jobs.Start(target);
            VerifyHealth(target);
            _store.WriteReleaseState(before with { Current = target });
        }
        catch (Exception e) when (Expected(e))
        {
            if (switched)
            {
                Restore(before);
            }

            if (path is not null)
            {
                _system.DeleteFileNoFollow(candidate);
            }

            throw;
        }

        if (current.Engine.Source == EngineBinarySource.AdminOverride)
        {
            _system.DeleteFileNoFollow(_staging.EnginePath(current));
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
