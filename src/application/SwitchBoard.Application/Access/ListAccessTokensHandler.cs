using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Domain.Access;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Access;

public static class ListAccessTokensHandler
{
    public static async Task<Result<IReadOnlyList<AccessTokenDto>, Error>> Handle(
        ListAccessTokens query,
        IAccessTokenRepository tokens,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();
        var list = await tokens.GetListAsync(cancellation);
        return Result.Success<IReadOnlyList<AccessTokenDto>, Error>([.. list.Select(token => token.ToDto(now))]);
    }
}
