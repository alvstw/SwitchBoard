namespace SwitchBoard.Platform.Contracts.Access;

/// <summary>What an access token allows its holder to do. Values are persisted; never renumber them.</summary>
[Flags]
public enum AccessPermissions
{
    None = 0,

    /// <summary>Read engine and routing state.</summary>
    Observe = 1,

    /// <summary>Change runtime routing state.</summary>
    Control = 2,

    /// <summary>Read the control audit trail and use administrative endpoints.</summary>
    Administer = 4,
}
