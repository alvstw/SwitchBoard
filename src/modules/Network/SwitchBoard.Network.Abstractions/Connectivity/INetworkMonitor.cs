namespace SwitchBoard.Network.Abstractions.Connectivity;

/// <summary>
/// The monitor, as the program that hosts it sees it: something to run for as long as the program runs. It
/// asks the probes, settles their answers, and says what they come to. Only a program that stays up hosts it;
/// a command that runs and ends does not.
/// </summary>
public interface INetworkMonitor
{
    /// <summary>
    /// Runs until it is told to stop. While the recovery mode is off it asks nothing, and waits to be switched on.
    /// </summary>
    Task RunAsync(CancellationToken stopping);
}
