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

    /// <summary>The operation was accepted; completion has not been observed.</summary>
    Accepted = 4,

    /// <summary>The operation's disposition could not be confirmed.</summary>
    Uncertain = 5,
}
