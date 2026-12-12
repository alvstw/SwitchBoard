using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Internal.Posture;

/// <summary>
/// Read-only port reporting the running macOS product version on this Mac.
/// </summary>
public interface IRunningMacOsVersionProvider
{
    MacOSVersion? ReadCurrentVersion();
}

/// <summary>
/// Read-only port for a bounded source reading one macOS security protection.
/// </summary>
public interface IProtectionSource
{
    /// <summary>Short diagnostic name of the source.</summary>
    string Name { get; }

    /// <summary>The protection this source reads.</summary>
    Protection Protection { get; }

    /// <summary>Where this source reads from.</summary>
    string Source { get; }

    /// <summary>Inclusive range of macOS versions on which this source was verified.</summary>
    VerifiedVersions VerifiedOn { get; }

    /// <summary>
    /// Reads this protection once at <paramref name="atUtc"/> without throwing on OS read failures.
    /// Unreadable sources return <see cref="PostureReading.NotRead"/>.
    /// </summary>
    ValueTask<PostureReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default);
}
