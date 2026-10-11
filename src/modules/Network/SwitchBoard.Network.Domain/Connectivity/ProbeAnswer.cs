namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>What one probe said, once. One answer decides nothing; a <see cref="Signal"/> settles them.</summary>
public enum ProbeAnswer
{
    /// <summary>What was asked for answered.</summary>
    Yes = 1,

    /// <summary>Nothing answered, or not in time.</summary>
    No = 2,

    /// <summary>Something answered, and it was not what was asked for.</summary>
    Other = 3,
}
