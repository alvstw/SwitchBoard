using CSharpFunctionalExtensions;

namespace SwitchBoard.Domain.Access;

public interface IAccessTokenRepository
{
    Task<Maybe<AccessToken>> FindAsync(AccessTokenId id, CancellationToken cancellationToken);

    Task<IReadOnlyList<AccessToken>> GetListAsync(CancellationToken cancellationToken);

    Task AddAsync(AccessToken token, CancellationToken cancellationToken);

    Task UpdateAsync(AccessToken token, CancellationToken cancellationToken);
}
