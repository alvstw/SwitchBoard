using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// The store's journal: the file beside the database in which what is written waits before it is moved into
/// the database itself. It grows to the largest piece of work it has carried and keeps that size, so whoever
/// removes a great deal from the store cuts it back afterwards.
/// </summary>
public interface IStoreJournal
{
    /// <summary>
    /// Moves everything the journal holds into the database and cuts the journal's file back to nothing.
    /// Answers with a <see cref="StoreUnavailableError"/>, and leaves the journal as it is, when something
    /// else is reading or writing the store at that moment. Nothing is lost by that: it is only not smaller.
    /// </summary>
    Task<UnitResult<Error>> CheckpointAsync(CancellationToken cancellationToken);
}
