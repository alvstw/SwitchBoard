namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>
/// Who, besides SwitchBoard, can reach the engine's controller. The controller is root-equivalent, so this is the
/// single most important fact about how the engine is hosted. Ordered from safest to most exposed.
/// </summary>
public enum ControllerExposure
{
    /// <summary>It could not be determined.</summary>
    Unknown = 0,

    /// <summary>No TCP controller answers. The controller is reachable only through its Unix socket.</summary>
    Closed = 1,

    /// <summary>A TCP controller answers, but only to callers that present its secret.</summary>
    SecretProtected = 2,

    /// <summary>A TCP controller answers any local process without a secret.</summary>
    Open = 3,
}
