using SwitchBoard.Kernel;
using SwitchBoard.Platform.Domain.Preferences;

namespace SwitchBoard.Platform.Internal.Preferences;

public interface IUserPreferencesRepository
{
    ValueTask<Result<UserPreferences>> GetAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveAsync(UserPreferences preferences, CancellationToken cancellationToken = default);
}
