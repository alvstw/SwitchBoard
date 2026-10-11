namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>What a diagnosis calls for. In watch mode it is recorded and not done.</summary>
public enum FollowUp
{
    /// <summary>Nothing. Most diagnoses are not faults a restart cures.</summary>
    Nothing = 0,

    /// <summary>Ask every probe at once and often for a while, to settle what is unclear.</summary>
    Burst = 1,

    /// <summary>Ask the broker to put the guard back.</summary>
    RestoreGuard = 2,

    /// <summary>Drop the engine's connections and cached answers, and recover if that has not cleared it.</summary>
    SoftResetThenRecovery = 3,

    /// <summary>Restart the engine under the guard.</summary>
    Recovery = 4,
}
