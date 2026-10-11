namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>How a control action ended. Values are persisted; never renumber them.</summary>
public enum ControlOutcome
{
    /// <summary>The change was applied.</summary>
    Succeeded = 1,

    /// <summary>The model refused the request; nothing was sent to the engine.</summary>
    Rejected = 2,

    /// <summary>The request was valid but could not be carried out.</summary>
    Failed = 3,
}
