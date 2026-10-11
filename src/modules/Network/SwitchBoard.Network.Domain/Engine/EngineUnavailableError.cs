using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>The engine could not be reached, or answered in a way SwitchBoard could not interpret.</summary>
public sealed record EngineUnavailableError(string Message) : UnavailableError(Message);
