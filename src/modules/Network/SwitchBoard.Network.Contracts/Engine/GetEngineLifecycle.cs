using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Reads the lifecycle authority's safe observation without asking for any physical effect.</summary>
public sealed record GetEngineLifecycle : IQuery<EngineLifecycleDto>;
