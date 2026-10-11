namespace SwitchBoard.Machine.Abstractions.Posture;

/// <summary>
/// The reading of this Mac's posture, as the program that hosts it sees it: something to run for as long as
/// the program runs. Only a program that stays up hosts it; a command that runs and ends reads posture once,
/// when it is asked for.
/// </summary>
public interface IPostureReader
{
    /// <summary>
    /// Runs until it is told to stop. It reads posture once as it starts and then every fifteen minutes, and
    /// wakes for nothing else. A reading that fails or does not come back is said once and never ends the run.
    /// </summary>
    Task RunAsync(CancellationToken stopping);
}
