namespace SwitchBoard.Platform.Contracts.Audit;

/// <summary>How the party behind a control action proved who it is. Values are persisted; never renumber them.</summary>
public enum ActorKind
{
    /// <summary>Authenticated over HTTP with an access token.</summary>
    AccessToken = 1,

    /// <summary>Ran the CLI as the account that owns the data directory.</summary>
    LocalOperator = 2,
}
