using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Coordinator;

public sealed partial class RootSupervisorCoordinator
{
    private void RecoverRevision()
    {
        // SECURITY INVARIANT: INV-GUARD-SELFHEAL
        // Retire any pre-crash SystemProxy journal before any engine starts so macOS never points at an unowned port.
        RestoreSystemProxyBestEffort();

        _outcome = _revisions.ReadOutcome();
        if (_outcome is not { } saved)
        {
            return;
        }

        _operationId = saved.LastOperationId;
        var phase = saved.LastOutcome switch
        {
            "Committed" => ConfigRevisionPhase.Committed,
            "RolledBack" => ConfigRevisionPhase.RolledBack,
            "RollbackFailed" => ConfigRevisionPhase.RollbackFailed,
            _ => ConfigRevisionPhase.Idle,
        };
        _revision = new(phase, saved.LastOperationId, saved.ActiveRevision, saved.PreviousGoodRevision);
        if (saved.ActiveRevision > 0)
        {
            _activePlan = _revisions.ReadVerifiedRevision(saved.ActiveRevision).Plan;
            ConfigureRecoveredGuard(_activePlan);
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Pending records retain the prior committed selection even across a crash between the two link swaps.
        _revisions.RestorePointers(saved.ActiveRevision);
        if (saved.LastOutcome == "Pending")
        {
            if (!saved.IsRollback && saved.InFlightRevision is { } candidate && candidate != saved.ActiveRevision &&
                candidate != saved.PreviousGoodRevision)
            {
                _revisions.Delete(candidate);
            }

            Persist(_revision, "Interrupted", saved.InFlightRevision, saved.IsRollback);
        }
    }

    private void Persist(ConfigRevisionState state, string result, long? candidateRevision = null, bool isRollback = false)
    {
        var record = new RevisionOutcomeRecord(state.ActiveRevision, state.PreviousGoodRevision, state.OperationId,
            result, _clock.GetUtcNow(), InFlightRevision: candidateRevision ?? state.InFlightRevision,
            IsRollback: isRollback);
        _revisions.SaveOutcome(record);
        _outcome = record;
    }

    private ConfigRevisionState NextRevision(ConfigRevisionEvent evt)
    {
        var result = ConfigRevisionFsm.Step(_revision, evt, Now());
        return result.Accepted ? result.NextState : throw new InvalidOperationException("Unexpected revision transition.");
    }

    private async Task<UnitResult> SubmitAsync(ConfigSubmitRevisionRequest request, long epoch, CancellationToken ct)
    {
        var op = NextOperation();
        var repair = _engine.Phase == EnginePhase.Faulted;
        if (repair && _engine.FaultKind == EngineFaultKind.BinaryIntegrityFault)
        {
            return new SecurityViolationError("Engine integrity must be restored before configuration repair.");
        }

        NetworkConfiguration? previous = null;
        if (_revision.ActiveRevision > 0)
        {
            previous = _revisions.ReadVerifiedConfiguration(_revision.ActiveRevision);
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Root independently compiles the typed canonical snapshot + exit secrets and derives RequiresRestart
        // and NetworkManagementPlan before advancing the revision FSM or invoking the engine.
        var compiled = _revisions.CompileCandidate(
            request.CanonicalSnapshotJson,
            request.ResolvedSecrets,
            request.ContentDigest,
            previous);
        if (compiled.IsFailure)
        {
            return compiled.Error;
        }

        var candidate = compiled.Value;
        var staged = false;
        Error failure = new ValidationFailedError("Configuration was not verified.");
        try
        {
            var submit = ConfigRevisionFsm.Step(_revision, new SubmitRevision(op, request.Revision,
                request.ExpectedActiveRevision, candidate.CompiledDigestHex, candidate.RequiresRestart, repair), Now());
            if (!submit.Accepted)
            {
                return new ConflictError("Stale revision or invalid content digest.");
            }

            _revision = submit.NextState;
            var stage = _revisions.WriteStaged(request.Revision, candidate);
            if (stage.IsFailure)
            {
                failure = stage.Error;
            }
            else
            {
                staged = true;
                _revision = NextRevision(new RevisionFilesWritten(op));
                Persist(_revision, "Pending");
                var validation = await ValidateAsync(request.Revision, ct);
                if (validation.IsFailure)
                {
                    failure = validation.Error;
                }
                else if (Current(epoch) && !ct.IsCancellationRequested)
                {
                    _revision = NextRevision(new RevisionValidationPassed(op));
                    _revisions.SwapActive(request.Revision);
                    if (ReconcileGuardForPlan(candidate.Plan, epoch).TryGetError(out var guardError))
                    {
                        failure = guardError;
                    }
                    else
                    {
                        var apply = await RunEngineAsync(candidate.RequiresRestart, repair ? request.Revision : null,
                            candidate.Plan, epoch, ct, request.Revision, allowPendingTransition: true);
                        if (apply.IsFailure)
                        {
                            failure = apply.Error;
                        }
                        else
                        {
                            _revision = NextRevision(new RevisionApplySucceeded(op));
                            if (await VerifyLiveAsync(op, epoch, ct))
                            {
                                var committed = NextRevision(new RevisionVerifyTimerElapsed(op));
                                if (Current(epoch) && !ct.IsCancellationRequested && _child is { Exit.Task.IsCompleted: false })
                                {
                                    var proxyResult = ReconcileSystemProxyForPlan(candidate.Plan, committed.OperationId, epoch);
                                    if (proxyResult.IsFailure)
                                    {
                                        failure = proxyResult.Error;
                                    }
                                    else
                                    {
                                        _revisions.SwapLkg(request.Revision);
                                        if (Current(epoch) && !ct.IsCancellationRequested && _child is { Exit.Task.IsCompleted: false })
                                        {
                                            Persist(committed, "Committed");
                                            _revision = committed;
                                            _activePlan = candidate.Plan;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                else
                {
                    failure = Interrupted;
                }
            }
        }
        catch (OperationCanceledException)
        {
            failure = new TimeoutError("Revision cancelled.");
        }
        catch (Exception)
        {
            failure = new UnavailableError("Revision could not be verified.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidate.CompiledYamlBytes);
        }

        if (_revision.Phase == ConfigRevisionPhase.Committed)
        {
            PersistDesiredRunningBestEffort(true, epoch);
            _revisions.PruneOldRevisions(ConfigRevisionFsm.PruneKeepCount, _revision.ActiveRevision,
                _revision.PreviousGoodRevision, null);
            return UnitResult.Success();
        }

        var afterSwap = _revision.Phase is ConfigRevisionPhase.Applying or ConfigRevisionPhase.Verifying;
        _revision = NextRevision(_revision.Phase switch
        {
            ConfigRevisionPhase.Staging => new RevisionStageFailed(op, "Staging failed."),
            ConfigRevisionPhase.Validating => new RevisionValidationFailed(op, "Validation failed."),
            ConfigRevisionPhase.Applying => new RevisionApplyFailed(op, "Application failed."),
            ConfigRevisionPhase.Verifying => new RevisionLiveCheckFailed(op, "Live verification failed."),
            _ => throw new InvalidOperationException(),
        });

        if (_revision.Phase == ConfigRevisionPhase.RollingBack)
        {
            // A client deadline cannot cancel compensation. An unseal still prevents reactivation.
            using var rescue = new CancellationTokenSource(TimeSpan.FromSeconds(30), _clock);
            await CompleteRollbackAsync(epoch, rescue.Token, request.Revision);
        }
        else
        {
            if (afterSwap)
            {
                await StopAsync(false, epoch);
                RestoreSystemProxyBestEffort();

                _revisions.RestorePointers(0);
            }

            Persist(_revision, "Rejected", request.Revision);
        }

        if (staged && _revision.Phase != ConfigRevisionPhase.RollbackFailed)
        {
            _revisions.Delete(request.Revision);
        }

        return failure;
    }

    private async Task<UnitResult> ValidateAsync(long revision, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var selected = _runtime.ResolveEngineExecutable();
        if (!selected.TryGetValue(out var engine))
        {
            return selected.Error;
        }

        if (!_runtime.VerifyEngineBinary(engine).TryGetValue(out var digest) || digest != engine.Sha256Hex)
        {
            return new SecurityViolationError("Engine binary verification failed.");
        }

        _revisions.ReadVerified(revision);
        return await _runtime.ValidateConfigOfflineAsync(engine, _layout.RevisionConfigPath(revision),
            _layout.EngineProvidersDir, _layout.EngineGeodataDir, ct);
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC & INV-FSM-TOTAL
    // Neither health alone nor elapsed time alone can commit. Exit observation preempts the timer.
    private async Task<bool> VerifyLiveAsync(long op, long epoch, CancellationToken ct)
    {
        if (_child is not { } child || !GuardReady(epoch))
        {
            return false;
        }

        var started = _clock.GetTimestamp();
        if (!await HealthyAsync(child, ct))
        {
            return false;
        }

        _revision = NextRevision(new RevisionLiveCheckPassed(op));
        using var timer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        while (_clock.GetElapsedTime(started) < _liveVerifyDuration)
        {
            // A timer can wake slightly early. Round up and recheck against the monotonic clock.
            var remaining = _liveVerifyDuration - _clock.GetElapsedTime(started);
            var millis = Math.Max(1, Math.Ceiling(remaining.TotalMilliseconds));
            var elapsed = Task.Delay(TimeSpan.FromMilliseconds(millis), _clock, timer.Token);
            if (await Task.WhenAny(elapsed, child.Exit.Task) != elapsed)
            {
                timer.Cancel();
                return false;
            }

            await elapsed;
        }

        return GuardReady(epoch) && _clock.GetElapsedTime(started) >= _liveVerifyDuration &&
            !child.Exit.Task.IsCompleted && (_liveVerifyDuration == TimeSpan.Zero || await HealthyAsync(child, ct));
    }

    private async Task<UnitResult> RollbackAsync(ConfigRollbackRequest request, long epoch, CancellationToken ct)
    {
        var transition = ConfigRevisionFsm.Step(_revision, new RevisionRollbackRequested(NextOperation(), request.TargetRevision), Now());
        if (!transition.Accepted || transition.NextState.RollbackTargetRevision is not { } target)
        {
            return new ConflictError("No eligible rollback target.");
        }

        if (!_files.VerifyRegularFile(_layout.RevisionConfigPath(target)))
        {
            return new NotFoundError("Rollback revision unavailable.");
        }

        Persist(transition.NextState, "Pending", target, isRollback: true);
        _revision = transition.NextState;
        return await CompleteRollbackAsync(epoch, ct, target);
    }

    private async Task<UnitResult> CompleteRollbackAsync(long epoch, CancellationToken ct, long? candidateRevision = null)
    {
        var op = _revision.OperationId;
        var target = _revision.RollbackTargetRevision!.Value;
        try
        {
            if (Current(epoch) && (await ValidateAsync(target, ct)).IsSuccess && Current(epoch))
            {
                var targetPlan = _revisions.ReadVerifiedRevision(target).Plan;
                _revisions.SwapActive(target);
                if (ReconcileGuardForPlan(targetPlan, epoch).IsSuccess
                    && (await RunEngineAsync(true, target, targetPlan, epoch, ct, target, allowPendingTransition: true)).IsSuccess
                    && _child is { } child
                    && await HealthyAsync(child, ct)
                    && GuardReady(epoch))
                {
                    var restored = NextRevision(new RevisionRollbackCompleted(op));
                    if (ReconcileSystemProxyForPlan(targetPlan, restored.OperationId, epoch).IsFailure)
                    {
                        throw new InvalidOperationException("Rollback system proxy reconciliation failed.");
                    }

                    _revisions.SwapLkg(target);
                    if (child.Exit.Task.IsCompleted || !GuardReady(epoch) || ct.IsCancellationRequested)
                    {
                        throw new InvalidOperationException("Rollback observation expired.");
                    }

                    Persist(restored, "RolledBack", candidateRevision);
                    _revision = restored;
                    _activePlan = targetPlan;
                    PersistDesiredRunningBestEffort(true, epoch);
                    return UnitResult.Success();
                }
            }
        }
        catch (Exception)
        {
            // Return to the durable selection and do not claim successful rollback without observed health.
        }

        _revision = NextRevision(new RevisionRollbackFailed(op, "Rollback not confirmed."));
        await StopAsync(false, epoch);
        _revisions.RestorePointers(_revision.ActiveRevision);
        Persist(_revision, "RollbackFailed", candidateRevision);
        GuardFaulted();
        return EngineUnavailable;
    }
}
