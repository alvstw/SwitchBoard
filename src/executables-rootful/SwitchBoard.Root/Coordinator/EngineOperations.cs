using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Layout;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.Coordinator;

public sealed partial class RootSupervisorCoordinator
{
    private sealed record Child(long Generation, long Epoch)
    {
        public TaskCompletionSource<int> Exit { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private volatile Child? _child;
    private static readonly UnavailableError EngineUnavailable = new("Engine operation not confirmed.");
    private static readonly ConflictError Interrupted = new("Operation superseded.");

    private bool StepEngine(EngineEvent evt)
    {
        var result = EngineLifecycleFsm.Step(_engine, evt, Now());
        if (!result.Accepted)
        {
            return false;
        }

        _engine = result.NextState;
        if (_engine.Phase == EnginePhase.Faulted)
        {
            GuardFaulted();
        }

        return true;
    }

    private async Task<UnitResult> OperateEngineAsync(IpcCommandKind command, long epoch, CancellationToken ct)
    {
        if (command == IpcCommandKind.EngineStop)
        {
            return await StopAsync(false, epoch);
        }

        if (_revision.Phase == ConfigRevisionPhase.RollbackFailed ||
            command == IpcCommandKind.EngineStart && _engine.Phase != EnginePhase.Stopped ||
            command == IpcCommandKind.EngineReload && _engine.Phase != EnginePhase.Running)
        {
            return new ConflictError("Engine command rejected in the current phase.");
        }

        if (_revision.ActiveRevision > 0)
        {
            CheckActive(_revision.ActiveRevision);
        }
        else if (!_layout.IsSandbox)
        {
            return new NotFoundError("No committed revision.");
        }

        return await RunEngineAsync(command != IpcCommandKind.EngineReload, null, epoch, ct);
    }

    private void CheckActive(long revision)
    {
        if (_files.ReadLink(_layout.ActiveConfigPath) != RootLayout.PhysicalPath(_layout.RevisionConfigPath(revision)))
        {
            throw new InvalidDataException("The active revision changed.");
        }

        _revisions.ReadVerified(revision);
    }

    private async Task<UnitResult> RunEngineAsync(bool restart, long? repairRevision, long epoch, CancellationToken ct)
    {
        if (ct.IsCancellationRequested || !Current(epoch))
        {
            return Interrupted;
        }

        if (_engine.Phase == EnginePhase.Faulted && (_engine.FaultKind == EngineFaultKind.BinaryIntegrityFault ||
            repairRevision is null || _child is not null))
        {
            return new ConflictError("Engine fault requires remediation.");
        }

        if (EnsureGuard(epoch).TryGetError(out var error))
        {
            return error;
        }

        var guarded = _guard.ConfiguredMode == GuardMode.GuardTunnel;
        if (_engine.Phase == EnginePhase.Running)
        {
            if (!restart && guarded == _engine.RequiresGuard)
            {
                return await ReloadAsync(epoch, ct);
            }

            if ((await StopAsync(guarded == _engine.RequiresGuard, epoch)).TryGetError(out var stopError))
            {
                return stopError;
            }
        }
        else if (_engine.Phase == EnginePhase.Backoff)
        {
            StepEngine(new EngineStopRequested());
        }

        if (_engine.Phase == EnginePhase.Stopped)
        {
            if (!StepEngine(new EngineStartRequested(NextOperation(), guarded, GuardReady(epoch))))
            {
                return Interrupted;
            }
        }
        else if (_engine.Phase == EnginePhase.Faulted && repairRevision.HasValue)
        {
            if (!StepEngine(new EngineRepairStartRequested(NextOperation(), repairRevision.Value, guarded, GuardReady(epoch))))
            {
                return Interrupted;
            }
        }

        return await StartVerifiedAsync(epoch, ct);
    }

    // SECURITY INVARIANT: INV-ENGINE-PINNED & INV-FSM-TOTAL
    // The observed digest must match the selected binary for this operation before allocating a child generation.
    private async Task<UnitResult> StartVerifiedAsync(long epoch, CancellationToken ct)
    {
        var verifying = _engine;
        if (verifying.Phase != EnginePhase.VerifyingBinary || _child is not null)
        {
            return Interrupted;
        }

        if (!_runtime.ResolveEngineExecutable().TryGetValue(out var executable) ||
            !_runtime.VerifyEngineBinary(executable).TryGetValue(out var hash) || hash != executable.Sha256Hex ||
            !StepEngine(new EngineBinaryVerified(verifying.OperationId, hash)))
        {
            StepEngine(new EngineBinaryVerificationFailed(verifying.OperationId, "Cannot verify engine."));
            return new SecurityViolationError("Engine integrity failure.");
        }

        if (ct.IsCancellationRequested || !GuardReady(epoch))
        {
            StepEngine(new EngineStopRequested());
            return Interrupted;
        }

        var generation = _engine.EngineGeneration;
        var child = new Child(generation, epoch);
        _child = child;
        var launched = _runtime.StartEngineProcess(executable, generation);
        if (!launched.TryGetValue(out var pid) || !StepEngine(new EngineProcessStarted(generation, pid)))
        {
            _child = null;
            StepEngine(new EngineHealthTimedOut(generation));
            ScheduleBackoff(epoch);
            return EngineUnavailable;
        }

        using var timeout = new CancellationTokenSource(EngineLifecycleFsm.StartupHealthTimeout, _clock);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, ct);
        try
        {
            while (!stop.IsCancellationRequested && GuardReady(epoch) && !child.Exit.Task.IsCompleted)
            {
                if (await HealthyAsync(child, stop.Token) && GuardReady(epoch) &&
                    StepEngine(new EngineHealthConfirmed(generation)))
                {
                    GuardRecovered(epoch);
                    return UnitResult.Success();
                }

                await Task.WhenAny(child.Exit.Task, Task.Delay(TimeSpan.FromMilliseconds(100), _clock, stop.Token));
            }
        }
        catch (OperationCanceledException)
        {
            // Resolve the child before reporting cancellation or timeout.
        }

        if (child.Exit.Task.IsCompleted)
        {
            await ObserveExitAsync(child);
        }
        else if (!GuardReady(epoch) || ct.IsCancellationRequested)
        {
            await StopAsync(false, epoch);
        }
        else if (StepEngine(new EngineHealthTimedOut(generation)))
        {
            _runtime.SendSigKill(pid);
            if (!await WaitForExitAsync(child, EngineLifecycleFsm.ForceKillTimeout))
            {
                StepEngine(new EngineForceKillTimedOut(generation));
            }
        }

        return EngineUnavailable;
    }

    private async Task<bool> HealthyAsync(Child child, CancellationToken ct)
    {
        try
        {
            var health = await _runtime.Controller.GetVersionAsync(ct);
            return health.TryGetValue(out var version) && !string.IsNullOrWhiteSpace(version) &&
                child == _child && child.Generation == _engine.EngineGeneration && !child.Exit.Task.IsCompleted &&
                !ct.IsCancellationRequested;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async Task<UnitResult> ReloadAsync(long epoch, CancellationToken ct)
    {
        if (_child is not { } child || !GuardReady(epoch) || !StepEngine(new EngineReloadRequested()))
        {
            return Interrupted;
        }

        using var timeout = new CancellationTokenSource(EngineLifecycleFsm.ReloadTimeout, _clock);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, ct);
        var succeeded = false;
        try
        {
            succeeded = (await _runtime.Controller.HotReloadActiveConfigAsync(_layout.ActiveConfigPath, stop.Token)).IsSuccess;
        }
        catch (Exception)
        {
            // The reducer handles failed and expired reloads through a supervised restart.
        }

        if (!GuardReady(epoch) || ct.IsCancellationRequested)
        {
            await StopAsync(false, epoch);
            return Interrupted;
        }

        if (succeeded && !timeout.IsCancellationRequested && !child.Exit.Task.IsCompleted)
        {
            return StepEngine(new EngineReloadSucceeded(child.Generation)) ? UnitResult.Success() : Interrupted;
        }

        StepEngine(timeout.IsCancellationRequested ? new EngineReloadTimedOut(child.Generation) :
            new EngineReloadFailed(child.Generation, "Reload failed."));
        if ((await FinishStopAsync(child)).IsFailure)
        {
            return EngineUnavailable;
        }

        return await StartVerifiedAsync(epoch, ct);
    }

    private async Task<UnitResult> StopAsync(bool restart, long epoch)
    {
        if (_engine.Phase == EnginePhase.Stopped && _child is null)
        {
            return UnitResult.Success();
        }

        if (_child is { } outstanding && _engine.Phase == EnginePhase.Faulted)
        {
            if (_engine.Pid is { } pid)
            {
                _runtime.SendSigKill(pid);
            }

            if (!await WaitForExitAsync(outstanding, EngineLifecycleFsm.ForceKillTimeout))
            {
                return EngineUnavailable;
            }
        }

        if (_engine.Phase != EnginePhase.Stopping &&
            !StepEngine(restart ? new EngineRestartRequested() : new EngineStopRequested()))
        {
            return Interrupted;
        }

        if (_child is { } child)
        {
            if ((await FinishStopAsync(child)).IsFailure)
            {
                return EngineUnavailable;
            }
        }

        if ((!restart || !Current(epoch)) && _engine.Phase == EnginePhase.VerifyingBinary)
        {
            StepEngine(new EngineStopRequested());
        }

        return restart && !Current(epoch) ? Interrupted : UnitResult.Success();
    }

    private async Task<UnitResult> FinishStopAsync(Child child)
    {
        if (_engine.Pid is not { } pid)
        {
            return EngineUnavailable;
        }

        _runtime.SendSigTerm(pid);
        if (!await WaitForExitAsync(child, EngineLifecycleFsm.StopGracePeriod))
        {
            if (!StepEngine(new EngineStopGraceExpired(child.Generation)))
            {
                return EngineUnavailable;
            }

            _runtime.SendSigKill(pid);
            if (!await WaitForExitAsync(child, EngineLifecycleFsm.ForceKillTimeout))
            {
                return EngineUnavailable;
            }
        }

        return UnitResult.Success();
    }

    private async Task<bool> WaitForExitAsync(Child child, TimeSpan timeout)
    {
        try
        {
            await child.Exit.Task.WaitAsync(timeout, _clock);
            await ObserveExitAsync(child);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    // SECURITY INVARIANT: INV-FSM-TOTAL
    // Wake a waiter under the operation lock without acquiring that same lock in the process callback.
    private void OnProcessExited(long generation, int exitCode)
    {
        if (_child is { } child && child.Generation == generation && child.Exit.TrySetResult(exitCode))
        {
            _ = HandleExitAsync(child);
        }
    }

    private async Task HandleExitAsync(Child child)
    {
        await _operations.WaitAsync();
        try
        {
            await ObserveExitAsync(child);
        }
        finally
        {
            _operations.Release();
        }
    }

    private async Task ObserveExitAsync(Child child)
    {
        if (_child != child || child.Generation != _engine.EngineGeneration)
        {
            return;
        }

        var code = await child.Exit.Task;
        _child = null;
        StepEngine(new EngineProcessExited(child.Generation, code, GuardReady(child.Epoch)));
        ScheduleBackoff(child.Epoch);
    }

    private void ScheduleBackoff(long epoch)
    {
        if (_engine is { Phase: EnginePhase.Backoff, CurrentBackoffDelay: { } delay } state)
        {
            _ = RetryAsync(state, epoch, delay);
        }
    }

    private async Task RetryAsync(EngineState state, long epoch, TimeSpan delay)
    {
        try
        {
            await Task.Delay(delay, _clock, _shutdown.Token);
            await _operations.WaitAsync(_shutdown.Token);
            try
            {
                if (_engine != state)
                {
                    return;
                }

                if (!GuardReady(epoch) || _revision.Phase == ConfigRevisionPhase.RollbackFailed ||
                    _revision.ActiveRevision == 0 && !_layout.IsSandbox)
                {
                    StepEngine(new EngineStopRequested());
                    return;
                }

                if (_revision.ActiveRevision > 0)
                {
                    CheckActive(_revision.ActiveRevision);
                }

                if (StepEngine(new EngineBackoffTimerElapsed(state.OperationId, true)))
                {
                    await StartVerifiedAsync(epoch, _shutdown.Token);
                }
            }
            finally
            {
                _operations.Release();
            }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            GuardFaulted();
        }
    }
}
