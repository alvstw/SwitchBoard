namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>How much a finding of the leak audit matters. There are two levels and no more.</summary>
public enum LeakSeverity
{
    /// <summary>It is a leak or an exposure now.</summary>
    Now = 1,

    /// <summary>Nothing leaks by it now. It is worth knowing.</summary>
    WorthKnowing = 2,
}
