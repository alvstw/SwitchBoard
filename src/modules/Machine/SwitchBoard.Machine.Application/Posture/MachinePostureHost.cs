using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Machine.Application.Posture;

/// <summary>Serializes scans while readers can still see the last completed assessment.</summary>
public sealed class MachinePostureHost(
    Func<DateTimeOffset, TimeSpan, CancellationToken, ValueTask<MachinePosture>> scanRunner,
    IFsmTransitionStore transitions,
    IEventStreamHub events,
    TimeProvider clock,
    IRunningMacOsVersionProvider? versionProvider = null,
    ISystemAuditRecorder? audit = null)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly long _origin = clock.GetTimestamp();
    private readonly BoundedRead<MacOSVersion?> _version = new(clock);
    private volatile Snapshot _latest = new(MachinePostureState.Initial, null);

    public ValueTask<Result<MachinePostureDto>> GetPostureAsync(
        AccessPermission callerPermission, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var snapshot = _latest;
        return snapshot.State.Phase == MachinePosturePhase.Uninitialized
            ? ReadAsync(null, callerPermission, cancellationToken)
            : ValueTask.FromResult(ToDto(snapshot, callerPermission));
    }

    public ValueTask<Result<MachinePostureDto>> ScanNowAsync(
        AccessPermission callerPermission, CancellationToken cancellationToken = default) =>
        ReadAsync(new PostureScanRequested(), callerPermission, cancellationToken);

    /// <summary>Call at startup and on the daemon timer. The reducer owns the interval.</summary>
    public async ValueTask<UnitResult> TickAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_latest.State.NextScheduledScanMonotonic > Clock().MonotonicNow)
        {
            return UnitResult.Success();
        }

        var result = await ReadAsync(new PostureTimerTick(), AccessPermission.Observe, cancellationToken);
        return result.IsFailure ? result.Error : UnitResult.Success();
    }

    private async ValueTask<Result<MachinePostureDto>> ReadAsync(
        MachinePostureEvent? request, AccessPermission permission, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var previous = _latest;
            if (request is null && previous.State.Phase != MachinePosturePhase.Uninitialized)
            {
                return ToDto(previous, permission);
            }

            var start = MachinePostureFsm.Step(previous.State, request ?? new PostureScanRequested(), Clock());
            var recorded = await transitions.RecordAsync(start.Record, cancellationToken);
            if (recorded.IsFailure)
            {
                return recorded.Error;
            }

            if (start.Effects is not [RunPostureScanEffect scan])
            {
                return ToDto(previous, permission);
            }

            MachinePosture posture;
            MacOSVersion? version;
            try
            {
                var running = versionProvider is null ? null : _version.RunAsync(
                    _ => ValueTask.FromResult(versionProvider.ReadCurrentVersion()), static _ => null,
                    scan.PerSourceDeadline, cancellationToken);
                posture = await scanRunner(start.Record.AtUtc, scan.PerSourceDeadline, cancellationToken);
                version = running is null ? null : await running;
                cancellationToken.ThrowIfCancellationRequested();
            }
            catch (Exception)
            {
                var failed = MachinePostureFsm.Step(start.NextState, new PostureScanFailed("Posture scan failed."), Clock());
                _latest = previous with { State = failed.NextState };
                recorded = await transitions.RecordAsync(failed.Record, CancellationToken.None);
                cancellationToken.ThrowIfCancellationRequested();
                return recorded.IsFailure ? recorded.Error : new UnavailableError("Posture scan failed.");
            }

            var completed = MachinePostureFsm.Step(start.NextState, new PostureScanCompleted(posture), Clock());
            var snapshot = new Snapshot(completed.NextState, version?.ToString());
            _latest = snapshot;
            recorded = await transitions.RecordAsync(completed.Record, CancellationToken.None);
            Error? auditError = null;
            foreach (var effect in completed.Effects)
            {
                switch (effect)
                {
                    case PublishPostureRegressionEventEffect regression:
                        events.Publish(new DaemonStreamEvent("machine.posture.regression", AccessPermission.Observe,
                            regression.Event.OccurredAtUtc, string.Join(", ", regression.Event.ExposedProtections)));
                        break;
                    case PublishPostureUiAlertEffect alert:
                        events.Publish(new DaemonStreamEvent("machine.posture.alert", AccessPermission.Observe,
                            completed.Record.AtUtc, alert.Message));
                        break;
                    case WritePostureRegressionAuditEffect auditEffect when audit is not null:
                        var postureDetail = auditEffect.ExposedProtections is { Count: > 0 } exposed
                            ? FormattableString.Invariant($"ExposedCount={auditEffect.ExposedCount}: {string.Join(", ", exposed)}")
                            : FormattableString.Invariant($"ExposedCount={auditEffect.ExposedCount}");
                        var audited = await audit.RecordSystemEventAsync(ControlActionKind.PostureRegressed, "machine:posture",
                            succeeded: true, postureDetail, CancellationToken.None);
                        if (audited.IsFailure)
                        {
                            auditError ??= audited.Error;
                            events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                                completed.Record.AtUtc, "Posture regression audit append failed."));
                        }
                        else if (!audited.Value)
                        {
                            events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                                completed.Record.AtUtc, "Posture regression audit anchor lagged."));
                        }
                        break;
                }
            }

            return recorded.IsFailure ? recorded.Error : auditError is not null ? auditError : ToDto(snapshot, permission);
        }
        finally
        {
            _gate.Release();
        }
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    private FsmClock Clock() => new(clock.GetUtcNow(), clock.GetElapsedTime(_origin, clock.GetTimestamp()));

    private static Result<MachinePostureDto> ToDto(Snapshot snapshot, AccessPermission permission)
    {
        var state = snapshot.State;
        if (state.LastPosture is not { } posture)
        {
            return new UnavailableError("No posture scan has completed.");
        }

        return new MachinePostureDto(state.Phase.ToString(), state.LastScanAtUtc, snapshot.Version,
            posture.Count(ReadingStanding.Protected), posture.Count(ReadingStanding.Exposed),
            posture.Count(ReadingStanding.Unverified), posture.Count(ReadingStanding.NotRead),
            posture.Count(ReadingStanding.NotJudged), [.. posture.Readings.Select(reading => ToDto(reading, permission))]);
    }

    private static ProtectionReadingDto ToDto(PostureReading reading, AccessPermission permission)
    {
        // SECURITY INVARIANT: INV-POSTURE-REDACTION
        // Detail can also carry names. Project each response from the private snapshot using the caller's grant.
        var administrators = reading.Protection == Protection.Administrators && reading.State == ReadingState.Members;
        var disclose = permission == AccessPermission.Administer;
        return new ProtectionReadingDto(reading.Protection, reading.Facts.Name, reading.Facts.Sense,
            reading.State, reading.Standing, reading.Source, reading.At,
            administrators && !disclose ? "Administrator account names require Administer permission." : reading.Detail,
            reading.Verified, reading.VerifiedOn?.ToString(), reading.NotReadBecause, reading.Version?.Value,
            administrators && disclose ? [.. reading.Members.Select(static name => name.Value)] : null,
            administrators ? reading.Members.Count : null);
    }

    private sealed record Snapshot(MachinePostureState State, string? Version);
}
