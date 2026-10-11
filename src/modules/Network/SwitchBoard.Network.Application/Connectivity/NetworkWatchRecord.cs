using System.Collections.Immutable;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>
/// The monitor's latest reading, kept where a query can have it without waiting for the monitor. The monitor
/// replaces it whole; a reader gets one reading or the next, never a mixture.
/// </summary>
internal sealed class NetworkWatchRecord : INetworkWatchRecord
{
    /// <summary>What there is to read while the recovery mode is off, or the monitor has not run.</summary>
    public static WatchReading SwitchedOff { get; } = new(
        RecoveryMode.Off,
        Diagnosis: null,
        Since: null,
        Bursting: false,
        Evidence.None,
        ImmutableDictionary<ProbeKind, DateTimeOffset>.Empty,
        []);

    private volatile WatchReading _reading = SwitchedOff;

    public WatchReading Read() => _reading;

    public void Write(WatchReading reading) => _reading = reading;
}
