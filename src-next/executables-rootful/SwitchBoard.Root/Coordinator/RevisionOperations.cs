using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Storage;

namespace SwitchBoard.Root.Coordinator;

public sealed partial class RootSupervisorCoordinator
{
    private void RecoverRevision()
    {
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
            _revisions.ReadVerified(saved.ActiveRevision);
        }

        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Pending records retain the prior committed selection even across a crash between the two link swaps.
        _revisions.RestorePointers(saved.ActiveRevision);
        if (saved.LastOutcome == "Pending")
        {
            if (saved.InFlightRevision is { } candidate && candidate != saved.ActiveRevision &&
                candidate != saved.PreviousGoodRevision)
            {
                _revisions.Delete(candidate);
            }

            Persist(_revision, "Interrupted");
        }
    }

    private void Persist(ConfigRevisionState state, string result)
    {
        var record = new RevisionOutcomeRecord(state.ActiveRevision, state.PreviousGoodRevision, state.OperationId,
            result, _clock.GetUtcNow(), InFlightRevision: state.InFlightRevision);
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

        var submit = ConfigRevisionFsm.Step(_revision, new SubmitRevision(op, request.Revision,
            request.ExpectedActiveRevision, request.ContentDigest, request.RequiresRestart, repair), Now());
        if (!submit.Accepted)
        {
            return new ConflictError("Stale revision or invalid content digest.");
        }

        _revision = submit.NextState;
        var staged = false;
        Error failure = new ValidationFailedError("Configuration was not verified.");
        try
        {
            // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
            // Stage independently verifies the closed schema and declared hash before any engine invocation.
            var stage = _revisions.Stage(request.Revision, request.CompiledYaml, request.ContentDigest);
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
                    var apply = await RunEngineAsync(request.RequiresRestart, repair ? request.Revision : null, epoch, ct);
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
                            _revisions.SwapLkg(request.Revision);
                            if (Current(epoch) && !ct.IsCancellationRequested && _child is { Exit.Task.IsCompleted: false })
                            {
                                Persist(committed, "Committed");
                                _revision = committed;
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

        if (_revision.Phase == ConfigRevisionPhase.Committed)
        {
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
            await CompleteRollbackAsync(epoch, rescue.Token);
        }
        else
        {
            if (afterSwap)
            {
                await StopAsync(false, epoch);
                _revisions.RestorePointers(0);
            }

            Persist(_revision, "Rejected");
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

        Persist(transition.NextState, "Pending");
        _revision = transition.NextState;
        return await CompleteRollbackAsync(epoch, ct);
    }

    private async Task<UnitResult> CompleteRollbackAsync(long epoch, CancellationToken ct)
    {
        var op = _revision.OperationId;
        var target = _revision.RollbackTargetRevision!.Value;
        try
        {
            if (Current(epoch) && (await ValidateAsync(target, ct)).IsSuccess && Current(epoch))
            {
                _revisions.SwapActive(target);
                if ((await RunEngineAsync(true, target, epoch, ct)).IsSuccess && _child is { } child &&
                    await HealthyAsync(child, ct) && GuardReady(epoch))
                {
                    var restored = NextRevision(new RevisionRollbackCompleted(op));
                    _revisions.SwapLkg(target);
                    if (child.Exit.Task.IsCompleted || !GuardReady(epoch) || ct.IsCancellationRequested)
                    {
                        throw new InvalidOperationException("Rollback observation expired.");
                    }

                    Persist(restored, "RolledBack");
                    _revision = restored;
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
        Persist(_revision, "RollbackFailed");
        GuardFaulted();
        return EngineUnavailable;
    }
}
