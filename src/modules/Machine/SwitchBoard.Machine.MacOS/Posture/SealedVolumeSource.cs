using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// Whether the system runs from a read-only snapshot of its volume, asked of the kernel in one call about how
/// "/" is mounted. A Mac that runs from the sealed system is mounted that way; one whose system volume has been
/// made writable is not.
/// </summary>
/// <remarks>
/// <para>
/// Verified on macOS 27.0.1 and re-verified on macOS 27.3.1, as a standard account in a login session: the call answers, with both flags set,
/// on a Mac whose own tool says the authenticated root is enabled.
/// </para>
/// <para>
/// What this does not say: that the snapshot's seal is intact. The mount flags do not hold that. A Mac told not
/// to require the seal shows it in system integrity protection, as one of the parts switched off.
/// </para>
/// </remarks>
internal sealed class SealedVolumeSource(IRunningMacOsVersionProvider versionProvider, RootMountCall ask)
    : ProtectionSource(versionProvider, Protection.SealedSystemVolume, SealedVolumeSource.Call)
{
    internal const string Call = "statfs(\"/\")";

    // MNT_RDONLY and MNT_SNAPSHOT of sys/mount.h.
    internal const uint ReadOnly = 0x00000001;
    internal const uint Snapshot = 0x40000000;

    public override VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27", "27");

    protected override Result<PostureReading> Read(DateTimeOffset at)
    {
        var answer = ask();
        if (answer.Failed)
        {
            return SourceReadings.Unanswered(answer.Error);
        }

        var flags = answer.Value.Flags;
        return (flags & (ReadOnly | Snapshot)) == (ReadOnly | Snapshot)
            ? PostureReading.Switched(Protection.SealedSystemVolume, on: true, Call, at, "The system is mounted read-only from a snapshot of its volume.")
            : PostureReading.Switched(Protection.SealedSystemVolume, on: false, Call, at, $"The system is not mounted read-only from a snapshot: its mount flags are 0x{flags:X8}.");
    }
}
