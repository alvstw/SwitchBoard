using SwitchBoard.Kernel;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Internal.Access;

public interface IAccessTokenRepository
{
    ValueTask<Result<AccessToken?>> FindByHashAsync(AccessTokenHash tokenHash, CancellationToken cancellationToken = default);

    ValueTask<Result<AccessToken?>> FindByIdAsync(AccessTokenId id, CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<AccessToken>>> ListAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<int>> CountActiveAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveAsync(AccessToken token, CancellationToken cancellationToken = default);

    ValueTask<Result<int>> TrimExpiredAndRevokedAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken = default);
}
