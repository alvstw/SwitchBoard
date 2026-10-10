using CSharpFunctionalExtensions;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Domain.Access;

namespace SwitchBoard.Persistence.Repositories;

internal sealed class EfAccessTokenRepository(SwitchBoardDbContext dbContext) : IAccessTokenRepository
{
    public async Task<Maybe<AccessToken>> FindAsync(AccessTokenId id, CancellationToken cancellationToken) =>
        Maybe.From(await dbContext.AccessTokens.FirstOrDefaultAsync(token => token.Id == id, cancellationToken));

    public async Task<IReadOnlyList<AccessToken>> GetListAsync(CancellationToken cancellationToken) =>
        await dbContext.AccessTokens
            .AsNoTracking()
            .OrderBy(token => token.IssuedAt)
            .ToListAsync(cancellationToken);

    public async Task AddAsync(AccessToken token, CancellationToken cancellationToken)
    {
        dbContext.AccessTokens.Add(token);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task UpdateAsync(AccessToken token, CancellationToken cancellationToken)
    {
        if (dbContext.Entry(token).State == EntityState.Detached)
        {
            dbContext.AccessTokens.Update(token);
        }

        await dbContext.SaveChangesAsync(cancellationToken);
    }
}
