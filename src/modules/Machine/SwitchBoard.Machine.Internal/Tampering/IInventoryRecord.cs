using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Internal.Tampering;

/// <summary>This Mac's watched sets as they were last read, for whoever asks.</summary>
public interface IInventoryRecord
{
    /// <summary>
    /// Every set's latest reading. In a program that reads them for as long as it runs this waits for nothing.
    /// Where nothing has been read yet, as in a command that runs and ends, the sets are read first, once.
    /// </summary>
    Task<Inventory> LatestAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Reads every set again, there and then, within the sources' deadline, and keeps what they answer. One
    /// reading is under way at a time: whoever asks while one is, waits for that one.
    /// </summary>
    Task<Inventory> ReadNowAsync(CancellationToken cancellationToken);
}
