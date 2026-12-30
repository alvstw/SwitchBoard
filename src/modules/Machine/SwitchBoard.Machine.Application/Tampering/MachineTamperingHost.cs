using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Machine.Application.Tampering;

public sealed class MachineTamperingHost(
    IReadOnlyList<IWatchedSetSource> sources,
    IRunningMacOsVersionProvider versionProvider,
    IMachineBaselineRepository baselines,
    IBaselineAnchorGateway anchor,
    IFsmTransitionStore transitions,
    IEventStreamHub events,
    TimeProvider clock,
    ISystemAuditRecorder? audit = null)
{
    private readonly WatchedSetScanner _scanner = new(sources, versionProvider, clock);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly long _origin = clock.GetTimestamp();
    private MachineTamperingState _state = MachineTamperingState.Initial;
    private string? _awaitingPin;
    private volatile CachedObservation? _latest;

    public ValueTask<Result<MachineTamperingDto>> GetTamperingAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return _latest is { } cached
            ? ValueTask.FromResult(Result.Success(cached.Dto))
            : ReadAsync(false, cancellationToken);
    }

    public async ValueTask<Result<WatchedSetMembersDto>> GetWatchedSetMembersAsync(
        GetWatchedSetMembersQuery query, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!Enum.IsDefined(query.Set))
        {
            return new InvalidValueError("Unknown watched set.", nameof(query.Set));
        }

        var observation = _latest;
        if (observation is null)
        {
            var loaded = await ReadObservationAsync(false, cancellationToken);
            if (loaded.IsFailure)
            {
                return loaded.Error;
            }

            observation = loaded.Value;
        }

        var comparison = observation.Comparisons[query.Set];
        var reading = comparison.Reading;
        var digest = observation.Inventory.Digest.Value;

        var offset = 0;
        if (query.Cursor is { } cursor)
        {
            var separator = cursor.IndexOf(':');
            if (separator <= 0
                || cursor.IndexOf(':', separator + 1) >= 0
                || !Fingerprint.IsDigest(cursor[..separator])
                || !int.TryParse(cursor.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out offset))
            {
                return new InvalidValueError("Invalid member cursor.", nameof(query.Cursor));
            }

            if (!string.Equals(cursor[..separator], digest, StringComparison.Ordinal))
            {
                return new ConflictError("Tampering inventory changed since this list was opened. Reload from the first page.");
            }

            if (!reading.IsRead || offset >= reading.Members.Count)
            {
                return new ConflictError("Tampering member cursor is out of range for the current inventory.");
            }
        }

        var limit = Math.Clamp(query.Limit, 1, TamperingLimits.MaxMembersPageLimit);
        if (!reading.IsRead)
        {
            return new WatchedSetMembersDto(reading.Set, comparison.State, reading.Source, reading.At,
                digest, reading.NotReadBecause?.ToString(), 0, 0, null, false, []);
        }

        var count = Math.Min(limit, reading.Members.Count - offset);
        var items = new WatchedMemberDto[count];
        for (var index = 0; index < count; index++)
        {
            var member = reading.Members[offset + index];
            items[index] = new WatchedMemberDto(member.Identity.Value, member.Fingerprint.Value, member.Detail);
        }

        var end = offset + items.Length;
        var more = end < reading.Members.Count;
        var nextCursor = more ? FormattableString.Invariant($"{digest}:{end}") : null;
        return new WatchedSetMembersDto(reading.Set, comparison.State, reading.Source, reading.At,
            digest, null, reading.Members.Count, items.Length, nextCursor, more, Array.AsReadOnly(items));
    }

    public ValueTask<Result<MachineTamperingDto>> ScanNowAsync(CancellationToken cancellationToken = default) =>
        ReadAsync(true, cancellationToken);

    public async ValueTask<UnitResult> TickAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_state.NextScheduledScanMonotonic > Clock().MonotonicNow)
            {
                return UnitResult.Success();
            }

            var result = await ScanAsync(new TamperingTimerTick(), cancellationToken);
            return result.IsFailure ? result.Error : UnitResult.Success();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async ValueTask<Result<MachineTamperingDto>> ReadAsync(
        bool forceScan, CancellationToken cancellationToken)
    {
        var observation = await ReadObservationAsync(forceScan, cancellationToken);
        return observation.IsFailure ? observation.Error : observation.Value.Dto;
    }

    private async ValueTask<Result<CachedObservation>> ReadObservationAsync(
        bool forceScan, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (!forceScan && _latest is { } cached)
            {
                return cached;
            }

            var scan = await ScanAsync(new TamperingScanRequested(), cancellationToken);
            return scan.IsFailure ? scan.Error : _latest!;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask<Result<PreparedBaselineApprovalDto>> PrepareApprovalAsync(
        PrepareMachineTamperingApprovalCommand command, CancellationToken cancellationToken = default)
    {
        // SECURITY INVARIANT: INV-ROOT-ANCHORS
        // A bearer grant cannot authorize baseline replacement, even with full access.
        if (command.Context?.Actor is not { Kind: ActorKind.LocalOperator, Permission: AccessPermission.Administer } actor)
        {
            return new ForbiddenError("Only a local operator may approve a machine baseline.");
        }

        var seen = Fingerprint.Create(command.SeenDigest);
        if (seen.IsFailure)
        {
            return seen.Error;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_state.Phase == MachineTamperingPhase.Uninitialized || _awaitingPin is not null)
            {
                var initial = await ScanAsync(new TamperingScanRequested(), cancellationToken);
                if (initial.IsFailure)
                {
                    return initial.Error;
                }
            }

            var fresh = await ScanAsync(new ApproveBaselineRequested(seen.Value.Value, actor.Identifier), cancellationToken);
            if (fresh.IsFailure)
            {
                return fresh.Error;
            }

            // SECURITY INVARIANT: PRES-MACHINE-READERS
            // Both the reducer and aggregate must agree on the inventory observed under this same lock.
            var inventory = fresh.Value.Inventory;
            var approval = MachineBaseline.Approve(inventory, seen.Value, actor.Identifier, clock, fresh.Value.Baseline);
            if (approval.IsFailure)
            {
                return approval.Error;
            }

            if (fresh.Value.Persist is not { } persist || persist.SeenDigest != inventory.Digest.Value)
            {
                return new InventoryNotAsSeenError();
            }

            var (baseline, approved) = approval.Value;
            var saved = await baselines.SaveAsync(baseline, cancellationToken);
            if (saved.IsFailure)
            {
                return saved.Error;
            }

            // SECURITY INVARIANT: INV-ROOT-ANCHORS
            // The operator takes this digest directly to Root. Saving invalidates the old comparison
            // but proves nothing about the pin. Reconcile the handoff on the next observation.
            _latest = null;
            _awaitingPin = approved.Digest.Value;
            var persisted = await StepAsync(new BaselineApprovalPersisted(_awaitingPin));
            if (persisted.IsFailure)
            {
                return persisted.Error;
            }

            if (persisted.Value is not [PinRootBaselineAnchorEffect handoff])
            {
                return new InternalError("The baseline was saved without an anchor request.");
            }

            return new PreparedBaselineApprovalDto(baseline.Id.Value, inventory.Digest.Value,
                handoff.BaselineAnchorDigest, baseline.Sets.Count, approved.OccurredAtUtc);
        }
        finally
        {
            try
            {
                if (_state.PendingApprovalSeenDigest is not null && _awaitingPin is null)
                {
                    await StepAsync(new BaselineApprovalPersistFailed("The baseline was not saved."));
                }
            }
            finally
            {
                _gate.Release();
            }
        }
    }

    private async ValueTask<Result<Observation>> ScanAsync(MachineTamperingEvent request, CancellationToken cancellationToken)
    {
        try
        {
            if (_awaitingPin is { } expected)
            {
                var pinned = await anchor.ReadPinnedDigestAsync(cancellationToken);
                if (pinned.IsSuccess && pinned.Value?.Value == expected)
                {
                    request = new RootBaselineAnchorPinned(expected);
                }
                else
                {
                    var failed = await StepAsync(new RootBaselineAnchorFailed(
                        "The operator's pin could not be confirmed.", IsUnavailable: pinned.IsFailure));
                    _awaitingPin = null;
                    if (failed.IsFailure)
                    {
                        return failed.Error;
                    }

                    request = new TamperingScanRequested();
                }
            }

            var started = await StepAsync(request);
            _awaitingPin = null;
            if (started.IsFailure)
            {
                return started.Error;
            }

            if (started.Value is not [RunTamperingScanEffect scan])
            {
                return new ConflictError("The tampering scan was not accepted.");
            }

            var inventory = await _scanner.ScanAsync(clock.GetUtcNow(), scan.PerSourceDeadline, cancellationToken);
            var loaded = await baselines.GetCurrentAsync(cancellationToken);
            if (loaded.IsFailure)
            {
                return loaded.Error;
            }

            var baseline = loaded.Value;
            var status = await anchor.VerifyAsync(baseline, cancellationToken);
            var digest = baseline.Sets.Count == 0 ? null : baseline.ComputeAnchorDigest().Value;
            var pinnedDigest = status == RootAnchorStatus.Matches ? digest : null;
            if (status is RootAnchorStatus.Mismatch or RootAnchorStatus.BaselineInvalid)
            {
                var pinned = await anchor.ReadPinnedDigestAsync(cancellationToken);
                pinnedDigest = pinned.IsSuccess ? pinned.Value?.Value : null;
            }

            cancellationToken.ThrowIfCancellationRequested();
            var completed = await StepAsync(new TamperingScanCompleted(inventory, baseline, status));
            if (completed.IsFailure)
            {
                return completed.Error;
            }

            var dto = ToDto(_state, inventory, digest, pinnedDigest, status);
            var comparisons = _state.LastComparisons!.ToDictionary(static comparison => comparison.Reading.Set);
            _latest = new CachedObservation(dto, inventory, comparisons);
            var persist = completed.Value.OfType<PersistBaselineEffect>().SingleOrDefault();
            return new Observation(inventory, baseline, persist);
        }
        finally
        {
            if (_state.Phase == MachineTamperingPhase.Scanning)
            {
                _latest = null;
                await StepAsync(new TamperingScanFailed("Tampering scan failed."));
            }
        }
    }

    private async ValueTask<Result<IReadOnlyList<MachineTamperingEffect>>> StepAsync(MachineTamperingEvent input)
    {
        var step = MachineTamperingFsm.Step(_state, input, Clock());
        _state = step.NextState;
        var recorded = await transitions.RecordAsync(step.Record, CancellationToken.None);
        Error? auditError = null;
        foreach (var effect in step.Effects)
        {
            switch (effect)
            {
                case PublishTamperingAlertEffect alert:
                    events.Publish(new DaemonStreamEvent("machine.tampering.drift", AccessPermission.Administer,
                        step.Record.AtUtc, alert.Message));
                    break;
                case PublishTamperingCriticalAlertEffect critical:
                    events.Publish(new DaemonStreamEvent("machine.tampering.anchor", AccessPermission.Administer,
                        step.Record.AtUtc, critical.Message));
                    break;
                case WriteTamperingDriftAuditEffect drift when audit is not null:
                    var driftAudit = await audit.RecordSystemEventAsync(ControlActionKind.TamperingDriftDetected, "machine:tampering",
                        succeeded: true, drift.Summary ?? FormattableString.Invariant($"ChangedSetCount={drift.ChangedSetCount}"), CancellationToken.None);
                    if (driftAudit.IsFailure)
                    {
                        auditError ??= driftAudit.Error;
                        events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                            step.Record.AtUtc, "Tampering drift audit append failed."));
                    }
                    else if (!driftAudit.Value)
                    {
                        events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                            step.Record.AtUtc, "Tampering drift audit anchor lagged."));
                    }
                    break;
                case WriteAnchorMismatchAuditEffect mismatch when audit is not null:
                    var mismatchAudit = await audit.RecordSystemEventAsync(ControlActionKind.BaselineAnchorMismatch, "machine:baseline",
                        succeeded: false, mismatch.Detail, CancellationToken.None);
                    if (mismatchAudit.IsFailure)
                    {
                        auditError ??= mismatchAudit.Error;
                        events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                            step.Record.AtUtc, "Baseline anchor mismatch audit append failed."));
                    }
                    else if (!mismatchAudit.Value)
                    {
                        events.Publish(new DaemonStreamEvent("machine.audit.degraded", AccessPermission.Administer,
                            step.Record.AtUtc, "Baseline anchor mismatch audit anchor lagged."));
                    }
                    break;
            }
        }

        if (recorded.IsFailure)
        {
            return recorded.Error;
        }

        if (auditError is not null)
        {
            return auditError;
        }

        return step.Accepted
            ? Result.Success(step.Effects)
            : new ConflictError(step.Record.Detail ?? "The tampering transition was refused.");
    }

    // SECURITY INVARIANT: INV-FSM-MONOTONIC
    private FsmClock Clock() => new(clock.GetUtcNow(), clock.GetElapsedTime(_origin, clock.GetTimestamp()));

    private static MachineTamperingDto ToDto(MachineTamperingState state, Inventory inventory,
        string? digest, string? pinnedDigest, RootAnchorStatus status)
    {
        var label = status switch
        {
            _ when state.NotUnderstoodRowCount > 0 => nameof(RootAnchorStatus.BaselineInvalid),
            RootAnchorStatus.Missing or RootAnchorStatus.Matches when digest is null => "NoBaseline",
            RootAnchorStatus.Missing => "AnchorMissing",
            RootAnchorStatus.Matches => "Matched",
            _ => status.ToString(),
        };

        return new MachineTamperingDto(state.Phase.ToString(), inventory.AsOf, inventory.Digest.Value,
            digest, pinnedDigest, label, state.NotUnderstoodRowCount,
            Array.AsReadOnly(state.LastComparisons!.Select(ToDto).ToArray()));
    }

    private static WatchedSetComparisonDto ToDto(SetComparison comparison)
    {
        var reading = comparison.Reading;
        var approved = comparison.Approval;
        return new WatchedSetComparisonDto(reading.Set, comparison.State, reading.Source, reading.At,
            reading.Verified, reading.VerifiedOn?.ToString(), reading.NotReadBecause?.ToString(),
            approved?.At, approved?.By.Value, approved?.On?.ToString(), reading.Members.Count, comparison.WithNewMacOS,
            Array.AsReadOnly(comparison.Changes.Select(static change =>
            {
                var (kind, identity, previous, current) = change;
                return new MemberChangeDto(kind, identity.Value, previous?.Value, current?.Value);
            }).ToArray()));
    }

    private sealed record CachedObservation(
        MachineTamperingDto Dto,
        Inventory Inventory,
        IReadOnlyDictionary<WatchedSet, SetComparison> Comparisons);

    private sealed record Observation(Inventory Inventory, MachineBaseline Baseline, PersistBaselineEffect? Persist);
}
