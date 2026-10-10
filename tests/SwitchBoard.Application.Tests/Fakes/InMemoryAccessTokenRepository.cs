using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Access;

namespace SwitchBoard.Application.Tests.Fakes;

internal sealed class InMemoryAccessTokenRepository : IAccessTokenRepository
{
    private readonly Dictionary<AccessTokenId, AccessToken> _tokens = [];

    public int UpdateCount { get; private set; }

    public IReadOnlyCollection<AccessToken> Tokens => _tokens.Values;

    public Task<Maybe<AccessToken>> FindAsync(AccessTokenId id, CancellationToken cancellationToken) =>
        Task.FromResult(Maybe.From(_tokens.GetValueOrDefault(id)));

    public Task<IReadOnlyList<AccessToken>> GetListAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<AccessToken>>([.. _tokens.Values.OrderBy(token => token.IssuedAt)]);

    public Task AddAsync(AccessToken token, CancellationToken cancellationToken)
    {
        _tokens.Add(token.Id, token);
        return Task.CompletedTask;
    }

    public Task UpdateAsync(AccessToken token, CancellationToken cancellationToken)
    {
        UpdateCount++;
        return Task.CompletedTask;
    }
}
