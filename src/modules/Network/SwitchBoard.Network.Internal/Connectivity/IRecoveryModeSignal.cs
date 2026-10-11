namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// Tells the monitor in this program that the recovery mode was changed here, so that it reads the mode again
/// now and not at its next look. It carries no mode: the monitor reads the store, as it does for a change
/// made by another program, which it finds by looking.
/// </summary>
public interface IRecoveryModeSignal
{
    void Changed();
}
