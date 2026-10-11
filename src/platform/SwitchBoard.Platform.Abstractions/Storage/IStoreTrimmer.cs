namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// The trimming of the store, as the program that hosts it sees it: something to run for as long as the program
/// runs. It keeps what the platform stores within its limits, the audit trail within its window and its cap
/// and dead access tokens no longer than they are kept, and in the same step has the audit trail's chain
/// verified as the trim left it. Only a program that stays up hosts it; a command that runs and ends trims
/// nothing.
/// </summary>
public interface IStoreTrimmer
{
    /// <summary>
    /// Runs until it is told to stop. It trims and verifies once as it starts and then once a day, and wakes
    /// for nothing else. A trim that fails is said once and left for the next day's, and so is a verification
    /// that could not be made; neither ends the run, and nor does a trail that does not verify.
    /// </summary>
    Task RunAsync(CancellationToken stopping);
}
