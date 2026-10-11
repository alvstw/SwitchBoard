using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>What the monitor knows at this moment, for whoever asks. The monitor writes it; nothing else does.</summary>
public interface INetworkWatchRecord
{
    WatchReading Read();
}

/// <summary>One reading of the monitor: where it stands, and the changes of diagnosis it remembers.</summary>
/// <param name="RecoveryMode">How far the monitor goes. When it is off, nothing else here means anything.</param>
/// <param name="Diagnosis">The diagnosis it last came to, or null before its first.</param>
/// <param name="Since">When it came to that diagnosis.</param>
/// <param name="Evidence">Every signal as it stands now.</param>
/// <param name="SignalsSince">When each signal took its present reading.</param>
/// <param name="Recent">The changes of diagnosis it remembers, oldest first, each with the evidence it was made from.</param>
public sealed record WatchReading(
    RecoveryMode RecoveryMode,
    Diagnosis? Diagnosis,
    DateTimeOffset? Since,
    bool Bursting,
    Evidence Evidence,
    IReadOnlyDictionary<ProbeKind, DateTimeOffset> SignalsSince,
    IReadOnlyList<RecordedDiagnosis> Recent);

/// <summary>A change of diagnosis with the moment it was made on the wall clock.</summary>
public sealed record RecordedDiagnosis(DateTimeOffset At, DiagnosisChange Change);
