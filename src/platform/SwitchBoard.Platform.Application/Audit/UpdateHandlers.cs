using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Application.Audit;

public sealed class UpdateHandlers(IUpdateFeedPort? updates = null)
{
    public ValueTask<Result<UpdateStatusDto>> GetStatusAsync(
        GetUpdateStatusQuery query, CancellationToken cancellationToken = default) =>
        updates is null
            ? ValueTask.FromResult<Result<UpdateStatusDto>>(new UnavailableError("Release feed inspection is not configured."))
            : updates.GetStatusAsync(cancellationToken);

    public ValueTask<Result<UpdateStatusDto>> CheckAsync(
        CheckForUpdateCommand command, CancellationToken cancellationToken = default) =>
        updates is null
            ? ValueTask.FromResult<Result<UpdateStatusDto>>(new UnavailableError("Release feed inspection is not configured."))
            : updates.CheckNowAsync(cancellationToken);
}
