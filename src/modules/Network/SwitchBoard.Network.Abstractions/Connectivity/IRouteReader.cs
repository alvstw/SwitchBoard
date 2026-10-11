namespace SwitchBoard.Network.Abstractions.Connectivity;

/// <summary>
/// The reading of this Mac's own routes, as the program that hosts it sees it: something to run for as long as
/// the program runs. Only a program that stays up hosts it. It reads this Mac and nothing else, and nothing is
/// changed because of what it reads.
/// </summary>
public interface IRouteReader
{
    /// <summary>
    /// Runs until it is told to stop. It reads once as it starts and then every thirty seconds, whatever the
    /// recovery mode, and wakes for nothing else. A reading that fails or does not come back is said once and
    /// never ends the run.
    /// </summary>
    Task RunAsync(CancellationToken stopping);
}
