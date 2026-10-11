using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

internal static class ConnectivityMappings
{
    /// <summary>The mode that is acted on, which is the stored one whenever that is a mode.</summary>
    public static RecoveryModeDto ToDto(this RecoveryPolicy policy) => new(policy.Effective, policy.ChangedAt);

    public static NetworkWatchDto ToDto(this WatchReading reading) => new(
        reading.RecoveryMode,
        reading.Diagnosis,
        reading.Diagnosis is { } diagnosis ? DiagnosisRules.Follows(diagnosis) : null,
        reading.Since,
        reading.Evidence.Settling,
        reading.Bursting,
        reading.Evidence.Network,
        reading.Evidence.ToDto(kind => reading.SignalsSince.TryGetValue(kind, out var since) ? since : null),
        [.. reading.Recent.Reverse().Select(ToDto)]);

    private static DiagnosisChangeDto ToDto(RecordedDiagnosis recorded) => new(
        recorded.At,
        recorded.Change.Previous,
        recorded.Change.Current,
        recorded.Change.Follows,
        recorded.Change.Evidence.Settling,
        recorded.Change.Evidence.Network,
        recorded.Change.Evidence.ToDto(_ => null));

    private static List<SignalDto> ToDto(this Evidence evidence, Func<ProbeKind, DateTimeOffset?> since) =>
        [.. evidence.Signals.Select(signal => new SignalDto(signal.Key, signal.Value.Reading, since(signal.Key), signal.Value.FailingFor.TotalSeconds, signal.Value.Failing))];
}
