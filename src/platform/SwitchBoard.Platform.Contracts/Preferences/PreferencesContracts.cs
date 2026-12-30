namespace SwitchBoard.Platform.Contracts.Preferences;

public static class PreferencesLimits
{
    public const int MaxTimeZoneLength = 64;
    public const string LocalTimeZone = "Local";
    public const string UtcTimeZone = "UTC";
}

public sealed record UserPreferencesDto(
    string TimeZone,
    DateTimeOffset? UpdatedAtUtc);
