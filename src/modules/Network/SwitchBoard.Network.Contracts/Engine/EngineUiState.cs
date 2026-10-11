namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Whether the gateway to the engine's own web UI is accepting connections.</summary>
public enum EngineUiState
{
    /// <summary>Nothing listens. This is the state at start and whenever nobody has asked for the engine UI.</summary>
    Closed = 1,

    /// <summary>The gateway listens on loopback until it is closed or its time runs out.</summary>
    Open = 2,
}
