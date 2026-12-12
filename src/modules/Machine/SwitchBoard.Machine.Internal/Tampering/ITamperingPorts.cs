using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Internal.Tampering;

/// <summary>
/// Read-only port for a bounded source reading one watched persistence or trust set.
/// </summary>
public interface IWatchedSetSource
{
    /// <summary>Short diagnostic name of the source.</summary>
    string Name { get; }

    /// <summary>The watched set this source reads.</summary>
    WatchedSet Set { get; }

    /// <summary>Where this source reads the set from.</summary>
    string Source { get; }

    /// <summary>Inclusive range of macOS versions on which this source was verified.</summary>
    VerifiedVersions VerifiedOn { get; }

    /// <summary>
    /// Reads this watched set once at <paramref name="atUtc"/> without throwing on OS read failures.
    /// Unreadable sets return <see cref="SetReading.NotRead"/>.
    /// </summary>
    ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default);
}

/// <summary>
/// Persistence port for loading and saving the approved <see cref="MachineBaseline"/> aggregate.
/// </summary>
public interface IMachineBaselineRepository
{
    /// <summary>
    /// Loads the current stored baseline, or <see cref="MachineBaseline.NeverApproved"/> when none exists.
    /// </summary>
    ValueTask<Result<MachineBaseline>> GetCurrentAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Persists an approved <see cref="MachineBaseline"/> atomically.
    /// </summary>
    ValueTask<UnitResult> SaveAsync(MachineBaseline baseline, CancellationToken cancellationToken = default);
}

/// <summary>
/// Gateway to the privileged supervisor's baseline anchor used to detect unauthorized baseline tampering.
/// </summary>
// SECURITY INVARIANT: INV-ROOT-ANCHORS
// Baseline anchor verification distinguishes all 5 RootAnchorStatus outcomes, and anchor updates are
// authorized exclusively over operator-authenticated local.sock, never daemon.sock.
public interface IBaselineAnchorGateway
{
    /// <summary>
    /// Reads the pinned baseline anchor digest from the privileged supervisor, or null when unpinned.
    /// </summary>
    ValueTask<Result<Fingerprint?>> ReadPinnedDigestAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Verifies <paramref name="baseline"/> against the privileged supervisor's pinned anchor.
    /// </summary>
    ValueTask<RootAnchorStatus> VerifyAsync(
        MachineBaseline baseline,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Pins the approved baseline anchor digest through the operator-authenticated anchor channel.
    /// </summary>
    ValueTask<UnitResult> PinAsync(
        Fingerprint anchorDigest,
        CancellationToken cancellationToken = default);
}
