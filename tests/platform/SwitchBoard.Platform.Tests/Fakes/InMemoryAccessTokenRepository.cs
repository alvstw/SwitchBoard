using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;

namespace SwitchBoard.Platform.Tests.Fakes;

internal sealed class InMemoryAccessTokenRepository : IAccessTokenRepository
{
    private readonly Dictionary<AccessTokenId, AccessToken> _tokens = [];

    public int UpdateCount { get; private set; }

    public IReadOnlyCollection<AccessToken> Tokens => _tokens.Values;

    /// <summary>The token each removal of dead tokens was called with: the caller's, or none once the trim is being finished.</summary>
    public List<CancellationToken> RemovalTokens { get; } = [];

    /// <summary>What a removal is answered with while the store is to refuse it.</summary>
    public Error? Refusal { get; set; }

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

    public Task<Result<int, Error>> RemoveDeadAsync(DeadTokenRetention retention, DateTimeOffset now, CancellationToken cancellationToken)
    {
        RemovalTokens.Add(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        if (Refusal is not null)
        {
            return Task.FromResult(Result.Failure<int, Error>(Refusal));
        }

        var dead = _tokens.Values.Where(token => retention.Removes(token, now)).Select(token => token.Id).ToList();
        dead.ForEach(id => _tokens.Remove(id));
        return Task.FromResult(Result.Success<int, Error>(dead.Count));
    }
}
