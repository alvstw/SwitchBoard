using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>the engine UI gateway cannot listen: this host does not offer it, or its port is taken.</summary>
public sealed record EngineUiUnavailableError(string Message) : UnavailableError(Message);
