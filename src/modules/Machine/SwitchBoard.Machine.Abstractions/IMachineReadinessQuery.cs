using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Machine.Abstractions;

/// <summary>
/// Summary of this Mac's observed security posture and tampering watch standing for cross-module callers.
/// </summary>
public sealed record MachineReadinessSummary(
    DateTimeOffset? LastPostureScanAtUtc,
    int ProtectedCount,
    int ExposedCount,
    int UnreadOrUnverifiedPostureCount,
    DateTimeOffset? LastTamperingScanAtUtc,
    IReadOnlyDictionary<WatchedSet, SetState> WatchedSetStates,
    ReadingStanding WorstPostureStanding);

/// <summary>
/// Read-only public module port exposing bounded Machine posture and tampering readiness without leaking domain internals.
/// </summary>
public interface IMachineReadinessQuery
{
    /// <summary>
    /// Returns the latest observed posture and tampering readiness summary for this Mac.
    /// </summary>
    ValueTask<Result<MachineReadinessSummary>> GetReadinessAsync(CancellationToken cancellationToken = default);
}

public sealed record GetMachinePostureQuery(AccessPermission CallerPermission)
    : IQuery<Result<MachinePostureDto>>;

public sealed record ScanMachinePostureCommand(AccessPermission CallerPermission)
    : ICommand<Result<MachinePostureDto>>;

public sealed record GetMachineTamperingQuery : IQuery<Result<MachineTamperingDto>>;

public sealed record GetWatchedSetMembersQuery(
    WatchedSet Set,
    string? Cursor = null,
    int Limit = TamperingLimits.DefaultMembersPageLimit)
    : IQuery<Result<WatchedSetMembersDto>>;

public sealed record ScanMachineTamperingCommand : ICommand<Result<MachineTamperingDto>>;

/// <summary>
/// Local-operator-only preparation step (via control.sock, never HTTP) that performs a fresh scan,
/// verifies the seen digest, saves the baseline to the store, and returns the exact anchor digest for
/// operator pinning over local.sock.
/// </summary>
public sealed record PrepareMachineTamperingApprovalCommand(
    string SeenDigest,
    ControlActionContext Context)
    : ICommand<Result<PreparedBaselineApprovalDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.BaselineApproved;

    public string Target => "machine-baseline";

    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        if (failure is null && outcome is PreparedBaselineApprovalDto prepared)
        {
            var anchor = prepared.ComputedAnchorDigest.Length > 12
                ? prepared.ComputedAnchorDigest[..12]
                : prepared.ComputedAnchorDigest;
            return FormattableString.Invariant(
                $"baseline {prepared.BaselineId:D}, {prepared.ApprovedSetCount} sets, anchor {anchor}...");
        }

        var seen = SeenDigest.Length > 12 ? SeenDigest[..12] : SeenDigest;
        return FormattableString.Invariant($"seen digest {seen}...");
    }
}
