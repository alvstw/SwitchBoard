using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Contracts.Engine;

public sealed record NetworkStatusDto(
    string EnginePhase,
    string RevisionPhase,
    string GuardPhase,
    long ActiveRevision,
    long PreviousGoodRevision,
    int? EnginePid,
    long DroppedPacketCount,
    long EngineGeneration,
    string FaultKind,
    string HealthPhase,
    RecoveryMode RecoveryMode,
    string RecoveryPhase,
    bool CircuitTripped,
    TrafficMode? TrafficMode,
    GuardMode? GuardMode,
    bool SupervisorReachable,
    string? EngineVersion);

public sealed record GuardStatusDto(
    GuardMode Mode,
    GuardFaultPolicy FaultPolicy,
    int FaultReleaseTimeoutSeconds,
    bool BlockIpv6WhenEngineIpv6Disabled,
    string Phase,
    long DroppedPacketCount,
    bool SupervisorReachable);
