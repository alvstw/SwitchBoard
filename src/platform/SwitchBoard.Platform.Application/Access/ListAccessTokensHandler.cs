using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Internal.Access;

namespace SwitchBoard.Platform.Application.Access;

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
