namespace SwitchBoard.Machine.Abstractions.Tampering;

/// <summary>
/// The reading of this Mac's watched sets, as the program that hosts it sees it: something to run for as long as
/// the program runs. Only a program that stays up hosts it; a command that runs and ends reads the sets once,
/// when it is asked for them.
/// </summary>
public interface IInventoryReader
{
    /// <summary>
    /// Runs until it is told to stop. It reads the watched sets once as it starts and then every fifteen
    /// minutes, and wakes for nothing else. A reading that fails or does not come back is said once and never
    /// ends the run. It only reads: it never approves, not even the first time.
    /// </summary>
    Task RunAsync(CancellationToken stopping);
}
