namespace SwitchBoard.Network.Contracts.Routing;

/// <summary>How the engine decides where a connection goes.</summary>
public enum RoutingMode
{
    /// <summary>The engine reported a mode SwitchBoard does not model yet.</summary>
    Unknown = 0,

    /// <summary>Each connection is matched against the rule list.</summary>
    Rule = 1,

    /// <summary>Every connection uses the global group's selection.</summary>
    Global = 2,

    /// <summary>Every connection leaves directly.</summary>
    Direct = 3,
}
