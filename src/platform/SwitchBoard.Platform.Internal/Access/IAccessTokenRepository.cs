using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Internal.Access;

public interface IAccessTokenRepository
{
    Task<Maybe<AccessToken>> FindAsync(AccessTokenId id, CancellationToken cancellationToken);

    Task<IReadOnlyList<AccessToken>> GetListAsync(CancellationToken cancellationToken);

    Task AddAsync(AccessToken token, CancellationToken cancellationToken);

    Task UpdateAsync(AccessToken token, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the tokens that <paramref name="retention"/> says go as of <paramref name="now"/>: reads the
    /// tokens, has the retention decide for each, and removes those in one statement. Answers how many were
    /// removed, which is none when no token has been dead that long; then nothing is written at all. It fails
    /// with a value, and not by throwing, when the store does not do what it is asked.
    /// </summary>
    /// <remarks>
    /// The caller can go away until what goes has been decided. After that the step is finished whatever the
    /// caller does.
    /// </remarks>
    Task<Result<int, Error>> RemoveDeadAsync(DeadTokenRetention retention, DateTimeOffset now, CancellationToken cancellationToken);
}
