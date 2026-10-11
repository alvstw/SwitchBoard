using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Internal.Posture;

/// <summary>This Mac's posture as it was last read, for whoever asks.</summary>
public interface IPostureRecord
{
    /// <summary>
    /// Every protection's latest reading. In a program that reads posture for as long as it runs this waits for
    /// nothing: it is what was last read. Where nothing has been read yet, as in a command that runs and ends,
    /// posture is read first, once, within the sources' deadline.
    /// </summary>
    Task<MachinePosture> LatestAsync(CancellationToken cancellationToken);
}
