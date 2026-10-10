using CSharpFunctionalExtensions;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Domain.Engine;

/// <summary>The engine as the domain sees it: a process that can be asked about its own state.</summary>
public interface IEngineGateway
{
    Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken);
}
