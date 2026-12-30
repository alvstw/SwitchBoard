using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

public enum MachineTamperingPhase
{
    Uninitialized = 1,
    Scanning = 2,
    Unapproved = 3,
    BaselineValid = 4,
    Drifted = 5,
    AnchorMismatch = 6,
    Incomplete = 7,
    AnchorUnavailable = 8,
}

public sealed record MachineTamperingState(
    MachineTamperingPhase Phase,
    Inventory? LastInventory = null,
    IReadOnlyList<SetComparison>? LastComparisons = null,
    string? PendingApprovalSeenDigest = null,
    string? PendingApprovalActor = null,
    string? LastAnchorDigest = null,
    int NotUnderstoodRowCount = 0,
    TimeSpan? NextScheduledScanMonotonic = null)
{
    public static MachineTamperingState Initial { get; } = new(MachineTamperingPhase.Uninitialized);
}

public abstract record MachineTamperingEvent;

public sealed record TamperingScanRequested : MachineTamperingEvent;
public sealed record TamperingTimerTick : MachineTamperingEvent;
public sealed record TamperingScanCompleted(Inventory Inventory, MachineBaseline Baseline, RootAnchorStatus AnchorStatus) : MachineTamperingEvent;
public sealed record TamperingScanFailed(string Reason) : MachineTamperingEvent;
public sealed record ApproveBaselineRequested(string SeenDigest, string Actor) : MachineTamperingEvent;
public sealed record BaselineApprovalPersisted(string BaselineAnchorDigest) : MachineTamperingEvent;
public sealed record BaselineApprovalPersistFailed(string Reason) : MachineTamperingEvent;
public sealed record RootBaselineAnchorPinned(string BaselineAnchorDigest) : MachineTamperingEvent;
public sealed record RootBaselineAnchorFailed(string Reason, bool IsUnavailable = false) : MachineTamperingEvent;

public abstract record MachineTamperingEffect;

public sealed record RunTamperingScanEffect(TimeSpan PerSourceDeadline) : MachineTamperingEffect;
public sealed record WriteAnchorMismatchAuditEffect(string Detail) : MachineTamperingEffect;
public sealed record WriteTamperingDriftAuditEffect(int ChangedSetCount, string? Summary = null) : MachineTamperingEffect;
public sealed record PublishTamperingAlertEffect(string Message) : MachineTamperingEffect;
public sealed record PublishTamperingCriticalAlertEffect(string Message) : MachineTamperingEffect;
public sealed record RejectApprovalInventoryChangedEffect(string ExpectedDigest, string ObservedDigest) : MachineTamperingEffect;
public sealed record PersistBaselineEffect(string SeenDigest, string Actor) : MachineTamperingEffect;

// SECURITY INVARIANT: INV-ROOT-ANCHORS
// SwitchBoard.Root accepts AnchorApproveBaselineDigest strictly over operator-authenticated local.sock, never daemon.sock.
public sealed record PinRootBaselineAnchorEffect(string BaselineAnchorDigest) : MachineTamperingEffect;

/// <summary>
/// Pure total FSM owning tampering scans across the 8 watched persistence and trust sets,
/// fresh-scan seen-digest approval, and 5-way root-owned anchor verification.
/// </summary>
public static class MachineTamperingFsm
{
    public const string Name = "MachineTamperingFsm";
    public static readonly TimeSpan ScanInterval = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan PerSourceDeadline = TimeSpan.FromSeconds(5);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    public static TransitionResult<MachineTamperingState, MachineTamperingEffect> Step(
        MachineTamperingState state,
        MachineTamperingEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        return (state.Phase, evt) switch
        {
            (MachineTamperingPhase.Scanning, TamperingScanRequested or TamperingTimerTick) => Reject(
                state,
                fromName,
                eventName,
                clock,
                "Scan already in progress."),

            (not MachineTamperingPhase.Scanning, TamperingScanRequested) when state.PendingApprovalSeenDigest is null => Accept(
                state with { Phase = MachineTamperingPhase.Scanning },
                fromName,
                eventName,
                clock,
                [new RunTamperingScanEffect(PerSourceDeadline)],
                "manual tampering scan started"),

            // SECURITY INVARIANT: INV-FSM-MONOTONIC
            (not MachineTamperingPhase.Scanning, TamperingTimerTick)
                when state.PendingApprovalSeenDigest is null
                     && (state.NextScheduledScanMonotonic is null || clock.MonotonicNow >= state.NextScheduledScanMonotonic.Value) => Accept(
                state with { Phase = MachineTamperingPhase.Scanning },
                fromName,
                eventName,
                clock,
                [new RunTamperingScanEffect(PerSourceDeadline)],
                "scheduled tampering scan started"),

            (not MachineTamperingPhase.Scanning, TamperingTimerTick) when state.PendingApprovalSeenDigest is null => Reject(
                state,
                fromName,
                eventName,
                clock,
                "Tampering scan interval has not elapsed on monotonic clock."),

            (MachineTamperingPhase.Scanning, TamperingScanCompleted completed) when Enum.IsDefined(completed.AnchorStatus) =>
                ClassifyScan(state, completed, fromName, eventName, clock),

            (MachineTamperingPhase.Scanning, TamperingScanFailed) => Accept(
                state with
                {
                    Phase = MachineTamperingPhase.Incomplete,
                    PendingApprovalSeenDigest = null,
                    PendingApprovalActor = null,
                    NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
                },
                fromName,
                eventName,
                clock,
                [],
                "tampering scan failed"),

            (not MachineTamperingPhase.Scanning and not MachineTamperingPhase.Uninitialized, ApproveBaselineRequested req) =>
                HandleApproveRequest(state, req, fromName, eventName, clock),

            // SECURITY INVARIANT: INV-ROOT-ANCHORS
            // Root only accepts PinRootBaselineAnchorEffect via operator local.sock AnchorApproveBaselineDigest (never daemon.sock).
            (not MachineTamperingPhase.Scanning, BaselineApprovalPersisted persisted)
                when state.PendingApprovalSeenDigest is not null && Fingerprint.IsDigest(persisted.BaselineAnchorDigest) => Accept(
                state,
                fromName,
                eventName,
                clock,
                [new PinRootBaselineAnchorEffect(persisted.BaselineAnchorDigest)],
                FormattableString.Invariant($"baseline persisted, anchor {ShortDigest(persisted.BaselineAnchorDigest)}")),

            (not MachineTamperingPhase.Scanning, BaselineApprovalPersistFailed) when state.PendingApprovalSeenDigest is not null => Accept(
                state with
                {
                    PendingApprovalSeenDigest = null,
                    PendingApprovalActor = null,
                },
                fromName,
                eventName,
                clock,
                [],
                "baseline persistence failed"),

            (not MachineTamperingPhase.Scanning, RootBaselineAnchorPinned pinned)
                when state.PendingApprovalSeenDigest is not null && Fingerprint.IsDigest(pinned.BaselineAnchorDigest) => Accept(
                state with
                {
                    Phase = MachineTamperingPhase.Scanning,
                    PendingApprovalSeenDigest = null,
                    PendingApprovalActor = null,
                    LastAnchorDigest = pinned.BaselineAnchorDigest,
                },
                fromName,
                eventName,
                clock,
                [new RunTamperingScanEffect(PerSourceDeadline)],
                FormattableString.Invariant($"root anchor pinned {ShortDigest(pinned.BaselineAnchorDigest)}")),

            // SECURITY INVARIANT: INV-ROOT-ANCHORS
            // Temporary Root unavailability yields AnchorUnavailable (never BaselineValid or false tamper alert);
            // genuine anchor failure forces AnchorMismatch + critical alert.
            (not MachineTamperingPhase.Scanning, RootBaselineAnchorFailed failed)
                when state.PendingApprovalSeenDigest is not null && failed.IsUnavailable => Accept(
                state with
                {
                    Phase = MachineTamperingPhase.AnchorUnavailable,
                    PendingApprovalSeenDigest = null,
                    PendingApprovalActor = null,
                    NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
                },
                fromName,
                eventName,
                clock,
                [],
                "root anchor pin unavailable"),

            (not MachineTamperingPhase.Scanning, RootBaselineAnchorFailed failed) when state.PendingApprovalSeenDigest is not null => Accept(
                state with
                {
                    Phase = MachineTamperingPhase.AnchorMismatch,
                    PendingApprovalSeenDigest = null,
                    PendingApprovalActor = null,
                },
                fromName,
                eventName,
                clock,
                [
                    new WriteAnchorMismatchAuditEffect(failed.Reason),
                    new PublishTamperingCriticalAlertEffect($"Failed to pin root baseline anchor: {failed.Reason}"),
                ],
                "root anchor pin failed"),

            _ => Reject(state, fromName, eventName, clock, $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    // SECURITY INVARIANT: INV-ROOT-ANCHORS & PRES-MACHINE-READERS
    // Distinguishes all 5 RootAnchorStatus outcomes, requires fresh-scan digest match before approval persistence,
    // and never classifies BaselineValid without verified anchor match.
    private static TransitionResult<MachineTamperingState, MachineTamperingEffect> ClassifyScan(
        MachineTamperingState state,
        TamperingScanCompleted completed,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var baseline = completed.Baseline;
        var inventory = completed.Inventory;
        var comparisons = baseline.Compare(inventory);

        var (classifiedPhase, normalEffects, scanDetail) = ClassifyNormal(baseline, comparisons, completed.AnchorStatus);
        var updatedAnchorDigest = baseline.Sets.Count > 0
            && completed.AnchorStatus == RootAnchorStatus.Matches
            && baseline.NotUnderstood == 0
            ? baseline.ComputeAnchorDigest().Value
            : state.LastAnchorDigest;

        if (state.PendingApprovalSeenDigest is { } expectedDigest)
        {
            if (!string.Equals(inventory.Digest.Value, expectedDigest, StringComparison.Ordinal))
            {
                normalEffects.Add(new RejectApprovalInventoryChangedEffect(expectedDigest, inventory.Digest.Value));
                return Accept(
                    state with
                    {
                        Phase = classifiedPhase,
                        LastInventory = inventory,
                        LastComparisons = comparisons,
                        PendingApprovalSeenDigest = null,
                        PendingApprovalActor = null,
                        LastAnchorDigest = updatedAnchorDigest,
                        NotUnderstoodRowCount = baseline.NotUnderstood,
                        NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
                    },
                    fromName,
                    eventName,
                    clock,
                    normalEffects,
                    FormattableString.Invariant($"approval rejected: inventory changed ({scanDetail})"));
            }

            if (!string.IsNullOrWhiteSpace(state.PendingApprovalActor))
            {
                return Accept(
                    state with
                    {
                        Phase = classifiedPhase,
                        LastInventory = inventory,
                        LastComparisons = comparisons,
                        LastAnchorDigest = updatedAnchorDigest,
                        NotUnderstoodRowCount = baseline.NotUnderstood,
                        NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
                    },
                    fromName,
                    eventName,
                    clock,
                    [new PersistBaselineEffect(expectedDigest, state.PendingApprovalActor)],
                    FormattableString.Invariant($"fresh scan matched seen digest {ShortDigest(expectedDigest)}"));
            }
        }

        return Accept(
            state with
            {
                Phase = classifiedPhase,
                LastInventory = inventory,
                LastComparisons = comparisons,
                PendingApprovalSeenDigest = null,
                PendingApprovalActor = null,
                LastAnchorDigest = updatedAnchorDigest,
                NotUnderstoodRowCount = baseline.NotUnderstood,
                NextScheduledScanMonotonic = clock.MonotonicNow + ScanInterval,
            },
            fromName,
            eventName,
            clock,
            normalEffects,
            scanDetail);
    }

    private static (MachineTamperingPhase Phase, List<MachineTamperingEffect> Effects, string Detail) ClassifyNormal(
        MachineBaseline baseline,
        IReadOnlyList<SetComparison> comparisons,
        RootAnchorStatus anchorStatus)
    {
        var effects = new List<MachineTamperingEffect>();

        var hasAnchorFailure = anchorStatus is RootAnchorStatus.Mismatch or RootAnchorStatus.BaselineInvalid
            || baseline.NotUnderstood > 0
            || (baseline.Sets.Count > 0 && anchorStatus == RootAnchorStatus.Missing);

        if (hasAnchorFailure)
        {
            var detail = baseline.NotUnderstood > 0
                ? FormattableString.Invariant($"Stored baseline contains {baseline.NotUnderstood} malformed row(s).")
                : FormattableString.Invariant($"Root baseline anchor {anchorStatus}.");
            effects.Add(new WriteAnchorMismatchAuditEffect(detail));
            effects.Add(new PublishTamperingCriticalAlertEffect(detail));
            return (MachineTamperingPhase.AnchorMismatch, effects, detail);
        }

        if (anchorStatus == RootAnchorStatus.Unavailable)
        {
            return (MachineTamperingPhase.AnchorUnavailable, effects, "root baseline anchor unavailable");
        }

        if (comparisons.Any(static c => c.State == SetState.Changed))
        {
            var changedCount = comparisons.Count(static c => c.State == SetState.Changed);
            var summary = FormatDriftSummary(comparisons);
            effects.Add(new WriteTamperingDriftAuditEffect(changedCount, summary));
            effects.Add(new PublishTamperingAlertEffect($"Persistence drift detected in {changedCount} watched set(s)."));
            return (MachineTamperingPhase.Drifted, effects, summary);
        }

        if (comparisons.Any(static c => c.State == SetState.NotApproved))
        {
            var unapproved = comparisons.Count(static c => c.State == SetState.NotApproved);
            return (MachineTamperingPhase.Unapproved, effects,
                FormattableString.Invariant($"{unapproved} set(s) awaiting approval"));
        }

        if (comparisons.Any(static c => c.State is SetState.NotRead or SetState.Unverified))
        {
            var incomplete = comparisons.Count(static c => c.State is SetState.NotRead or SetState.Unverified);
            return (MachineTamperingPhase.Incomplete, effects,
                FormattableString.Invariant($"{incomplete} set(s) incomplete"));
        }

        return (MachineTamperingPhase.BaselineValid, effects,
            FormattableString.Invariant($"{comparisons.Count} set(s) match approved baseline"));
    }

    // SECURITY INVARIANT: INV-POSTURE-REDACTION
    // Drift summaries contain only watched-set enum names and change counts, never member identities.
    private static string FormatDriftSummary(IReadOnlyList<SetComparison> comparisons)
    {
        var parts = new List<string>();
        foreach (var comparison in comparisons)
        {
            if (comparison.State != SetState.Changed)
            {
                continue;
            }

            var added = comparison.Changes.Count(static c => c.Kind == MemberChangeKind.Added);
            var removed = comparison.Changes.Count(static c => c.Kind == MemberChangeKind.Removed);
            var changed = comparison.Changes.Count(static c => c.Kind == MemberChangeKind.Changed);
            parts.Add(FormattableString.Invariant($"{comparison.Reading.Set} (+{added}/-{removed}/~{changed})"));
        }

        return string.Join(", ", parts);
    }

    private static string ShortDigest(string digest) =>
        digest.Length > 12 ? $"{digest[..12]}..." : digest;

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Forces a fresh bounded scan before approving and persisting the baseline to prevent TOCTOU drift approval.
    private static TransitionResult<MachineTamperingState, MachineTamperingEffect> HandleApproveRequest(
        MachineTamperingState state,
        ApproveBaselineRequested req,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        if (state.PendingApprovalSeenDigest is not null)
        {
            return Reject(state, fromName, eventName, clock, "Approval already in progress.");
        }

        if (!Fingerprint.IsDigest(req.SeenDigest))
        {
            return Reject(state, fromName, eventName, clock, "Seen digest must be 64 lowercase hexadecimal characters.");
        }

        if (!Approver.Create(req.Actor).TryGetValue(out var approver))
        {
            return Reject(state, fromName, eventName, clock, "Approver name is invalid.");
        }

        return Accept(
            state with
            {
                Phase = MachineTamperingPhase.Scanning,
                PendingApprovalSeenDigest = req.SeenDigest,
                PendingApprovalActor = approver.Value,
            },
            fromName,
            eventName,
            clock,
            [new RunTamperingScanEffect(PerSourceDeadline)],
            FormattableString.Invariant($"fresh scan for approval {ShortDigest(req.SeenDigest)}"));
    }

    private static TransitionResult<MachineTamperingState, MachineTamperingEffect> Accept(
        MachineTamperingState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<MachineTamperingEffect> effects,
        string? detail = null) =>
        TransitionResult<MachineTamperingState, MachineTamperingEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            detail: detail);

    private static TransitionResult<MachineTamperingState, MachineTamperingEffect> Reject(
        MachineTamperingState state,
        string fromName,
        string eventName,
        FsmClock clock,
        string reason) =>
        TransitionResult<MachineTamperingState, MachineTamperingEffect>.Reject(
            Name,
            fromName,
            eventName,
            state,
            clock,
            detail: reason);
}
