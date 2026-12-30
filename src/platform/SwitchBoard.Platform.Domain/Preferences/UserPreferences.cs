using System.Collections.Frozen;
using System.Text.RegularExpressions;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Contracts.Preferences;

namespace SwitchBoard.Platform.Domain.Preferences;

/// <summary>
/// Canonical display timezone preference: <c>Local</c>, <c>UTC</c>, or a valid IANA timezone identifier.
/// </summary>
public sealed partial record DisplayTimeZone
{
    private static readonly Lazy<FrozenSet<string>> CanonicalSystemZones = new(BuildCanonicalSystemZones);

    private DisplayTimeZone(string value) => Value = value;

    public string Value { get; }

    public static DisplayTimeZone Local { get; } = new(PreferencesLimits.LocalTimeZone);

    public static DisplayTimeZone Utc { get; } = new(PreferencesLimits.UtcTimeZone);

    public static Result<DisplayTimeZone> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Any(char.IsControl))
        {
            return new InvalidValueError(
                "Timezone must be 'Local', 'UTC', or a valid canonical IANA timezone identifier.",
                "timeZone");
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > PreferencesLimits.MaxTimeZoneLength
            || trimmed.Contains("..", StringComparison.Ordinal))
        {
            return new InvalidValueError(
                "Timezone must be 'Local', 'UTC', or a valid canonical IANA timezone identifier.",
                "timeZone");
        }

        if (string.Equals(trimmed, PreferencesLimits.LocalTimeZone, StringComparison.Ordinal))
        {
            return Local;
        }

        if (string.Equals(trimmed, PreferencesLimits.UtcTimeZone, StringComparison.Ordinal))
        {
            return Utc;
        }

        if (!IanaZoneRegex().IsMatch(trimmed))
        {
            return new InvalidValueError(
                "Timezone must be 'Local', 'UTC', or a valid canonical IANA timezone identifier.",
                "timeZone");
        }

        if (CanonicalSystemZones.Value.Contains(trimmed)
            || (TimeZoneInfo.TryConvertIanaIdToWindowsId(trimmed, out _)
                && TimeZoneInfo.TryFindSystemTimeZoneById(trimmed, out _)))
        {
            return new DisplayTimeZone(trimmed);
        }

        return new InvalidValueError(
            "Timezone must be 'Local', 'UTC', or a valid canonical IANA timezone identifier.",
            "timeZone");
    }

    public override string ToString() => Value;

    private static FrozenSet<string> BuildCanonicalSystemZones() =>
        TimeZoneInfo.GetSystemTimeZones()
            .Select(static zone => zone.Id)
            .ToFrozenSet(StringComparer.Ordinal);

    [GeneratedRegex(@"^[A-Z][A-Za-z0-9_+-]{0,20}(?:/[A-Z][A-Za-z0-9_+-]{0,31}){1,2}\z", RegexOptions.CultureInvariant)]
    private static partial Regex IanaZoneRegex();
}

public sealed record UserPreferencesUpdatedEvent(
    DisplayTimeZone PreviousTimeZone,
    DisplayTimeZone CurrentTimeZone,
    DateTimeOffset OccurredAtUtc)
    : DomainEvent(OccurredAtUtc);

/// <summary>
/// Aggregate root governing per-installation SwitchBoard display preferences.
/// </summary>
public sealed class UserPreferences
{
    public DisplayTimeZone TimeZone { get; private set; }

    public DateTimeOffset? UpdatedAtUtc { get; private set; }

    private UserPreferences(DisplayTimeZone timeZone, DateTimeOffset? updatedAtUtc)
    {
        TimeZone = timeZone;
        UpdatedAtUtc = updatedAtUtc;
    }

    public static UserPreferences CreateDefault() => new(DisplayTimeZone.Local, updatedAtUtc: null);

    public static Result<UserPreferences> Rehydrate(DisplayTimeZone timeZone, DateTimeOffset? updatedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(timeZone);
        if (updatedAtUtc.HasValue && updatedAtUtc.Value.Offset != TimeSpan.Zero)
        {
            return new InvalidValueError("UpdatedAtUtc must be a UTC timestamp.", nameof(updatedAtUtc));
        }

        return new UserPreferences(timeZone, updatedAtUtc);
    }

    public Result<UserPreferencesUpdatedEvent> UpdateTimeZone(DisplayTimeZone timeZone, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(timeZone);
        ArgumentNullException.ThrowIfNull(clock);

        var previous = TimeZone;
        var now = clock.GetUtcNow();
        TimeZone = timeZone;
        UpdatedAtUtc = now;
        return new UserPreferencesUpdatedEvent(previous, timeZone, now);
    }
}
