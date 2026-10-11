namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>What the monitor knows at one moment.</summary>
/// <param name="RecoveryMode">How far the monitor goes. When it is off, nothing is asked and the rest says nothing.</param>
/// <param name="Diagnosis">What the signals say together, or null before the monitor has come to one.</param>
/// <param name="WouldFollow">What the diagnosis calls for. In watch mode it is recorded here and not done.</param>
/// <param name="Since">When the monitor came to this diagnosis.</param>
/// <param name="Settling">Whether failures are not being counted yet: after a wake, a change of network, or a fresh engine.</param>
/// <param name="Bursting">Whether every probe is being asked often, to settle something.</param>
/// <param name="Network">The state the broker keeps the network in, once there is a broker to ask.</param>
/// <param name="Signals">Every probe with what its answers come to.</param>
/// <param name="Recent">The changes of diagnosis the monitor remembers, newest first.</param>
public sealed record NetworkWatchDto(
    RecoveryMode RecoveryMode,
    Diagnosis? Diagnosis,
    FollowUp? WouldFollow,
    DateTimeOffset? Since,
    bool Settling,
    bool Bursting,
    NetworkState Network,
    IReadOnlyList<SignalDto> Signals,
    IReadOnlyList<DiagnosisChangeDto> Recent);

/// <param name="Since">When the signal took this reading, when the monitor has seen it change.</param>
/// <param name="FailingForSeconds">
/// For a signal that is down, how long its failures have gone on: from the first of them to the latest one
/// heard. Zero otherwise.
/// </param>
/// <param name="Failing">
/// Whether its last answer was a failure. A signal that is up and failing is on its way down, and is not taken
/// as proof that anything works.
/// </param>
public sealed record SignalDto(ProbeKind Probe, SignalReading Reading, DateTimeOffset? Since, double FailingForSeconds, bool Failing);

/// <summary>
/// One change of diagnosis, with everything it was made from. The signals here are the diagnosis function's
/// exact input, so the diagnosis can be made again from them.
/// </summary>
public sealed record DiagnosisChangeDto(
    DateTimeOffset At,
    Diagnosis? Previous,
    Diagnosis Diagnosis,
    FollowUp WouldFollow,
    bool Settling,
    NetworkState Network,
    IReadOnlyList<SignalDto> Signals);
