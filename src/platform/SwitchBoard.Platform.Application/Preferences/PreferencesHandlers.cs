using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Preferences;
using SwitchBoard.Platform.Domain.Preferences;
using SwitchBoard.Platform.Internal.Preferences;

namespace SwitchBoard.Platform.Application.Preferences;

public sealed class PreferencesHandlers(
    IUserPreferencesRepository repository,
    IMessageBus bus,
    IEventStreamHub events,
    TimeProvider clock)
{
    public async ValueTask<Result<UserPreferencesDto>> GetAsync(
        GetUserPreferencesQuery query, CancellationToken cancellationToken = default)
    {
        var current = await repository.GetAsync(cancellationToken);
        return current.Map(static prefs => new UserPreferencesDto(prefs.TimeZone.Value, prefs.UpdatedAtUtc));
    }

    public async ValueTask<Result<UserPreferencesDto>> UpdateAsync(
        UpdateUserPreferencesCommand command, CancellationToken cancellationToken = default)
    {
        var tz = DisplayTimeZone.Create(command.TimeZone);
        if (tz.IsFailure)
        {
            return tz.Error;
        }

        var current = await repository.GetAsync(cancellationToken);
        if (current.IsFailure)
        {
            return current.Error;
        }

        var updatedEvent = current.Value.UpdateTimeZone(tz.Value, clock);
        if (updatedEvent.IsFailure)
        {
            return updatedEvent.Error;
        }

        var saved = await repository.SaveAsync(current.Value, cancellationToken);
        if (saved.IsFailure)
        {
            return saved.Error;
        }

        await bus.PublishAsync(updatedEvent.Value, CancellationToken.None);
        events.Publish(new DaemonStreamEvent(
            "platform.preferences.changed",
            AccessPermission.Observe,
            clock.GetUtcNow(),
            "Platform preferences updated."));

        return new UserPreferencesDto(current.Value.TimeZone.Value, current.Value.UpdatedAtUtc);
    }
}
