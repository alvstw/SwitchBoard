using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Platform.Tests.Fakes;

/// <summary>A journal that counts how often it was cut back, and can be in use when it is asked.</summary>
internal sealed class FakeStoreJournal : IStoreJournal
{
    /// <summary>The token each checkpoint was called with.</summary>
    public List<CancellationToken> Checkpoints { get; } = [];

    /// <summary>What a checkpoint is answered with while the store is in use.</summary>
    public Error? Refusal { get; set; }

    public Task<UnitResult<Error>> CheckpointAsync(CancellationToken cancellationToken)
    {
        Checkpoints.Add(cancellationToken);
        return Task.FromResult(Refusal is null ? UnitResult.Success<Error>() : UnitResult.Failure(Refusal));
    }
}
