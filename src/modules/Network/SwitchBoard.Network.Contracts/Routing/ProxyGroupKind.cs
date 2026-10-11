namespace SwitchBoard.Network.Contracts.Routing;

/// <summary>How a proxy group decides which member carries traffic.</summary>
public enum ProxyGroupKind
{
    /// <summary>The engine reported a kind SwitchBoard does not model yet.</summary>
    Unknown = 0,

    /// <summary>The operator chooses the member.</summary>
    Selector = 1,

    /// <summary>The engine uses the first healthy member in order.</summary>
    Fallback = 2,

    /// <summary>The engine uses the member with the lowest measured delay.</summary>
    UrlTest = 3,

    /// <summary>The engine spreads connections across members.</summary>
    LoadBalance = 4,

    /// <summary>Traffic is chained through every member.</summary>
    Relay = 5,
}
