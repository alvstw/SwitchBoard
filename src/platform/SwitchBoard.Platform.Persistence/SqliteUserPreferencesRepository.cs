using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Preferences;
using SwitchBoard.Platform.Domain.Preferences;
using SwitchBoard.Platform.Internal.Preferences;

namespace SwitchBoard.Platform.Persistence;

public sealed class SqliteUserPreferencesRepository(IStorageLocation location) : IUserPreferencesRepository
{
    public ValueTask<Result<UserPreferences>> GetAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
        {
            using var row = db.Prepare("""
                SELECT display_time_zone, updated_at_utc
                FROM platform_preferences
                WHERE id = 1;
                """);
            row.RequireRow();
            var rawTimeZone = row.Text(0);
            if (string.IsNullOrWhiteSpace(rawTimeZone)
                || rawTimeZone.Any(char.IsControl)
                || Encoding.UTF8.GetByteCount(rawTimeZone) > PreferencesLimits.MaxTimeZoneLength)
            {
                throw new InvalidDataException();
            }

            var parsed = DisplayTimeZone.Create(rawTimeZone);
            var timeZone = parsed.IsSuccess ? parsed.Value : DisplayTimeZone.Local;
            var updatedAtUtc = row.IsNull(1) ? (DateTimeOffset?)null : row.Utc(1);
            return SqliteStatement.Stored(UserPreferences.Rehydrate(timeZone, updatedAtUtc));
        });

    public ValueTask<UnitResult> SaveAsync(UserPreferences preferences, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            ArgumentNullException.ThrowIfNull(preferences);
            if (!preferences.UpdatedAtUtc.HasValue)
            {
                throw new StoreException(new InvalidValueError("UpdatedAtUtc is required when saving preferences."));
            }

            using var update = db.Prepare("""
                UPDATE platform_preferences
                SET display_time_zone = ?1, updated_at_utc = ?2
                WHERE id = 1;
                """);
            update.Bind(1, preferences.TimeZone.Value);
            update.BindUtc(2, preferences.UpdatedAtUtc.Value);
            update.Execute();
            if (db.Changes != 1)
            {
                throw new InvalidDataException();
            }
        });
}
