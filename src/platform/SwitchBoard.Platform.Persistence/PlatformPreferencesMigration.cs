using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

public sealed class PlatformPreferencesMigration : IStoreMigration
{
    public string OwnerName => "Platform";

    public int TargetVersion => 2;

    public IReadOnlyList<string> Statements { get; } =
    [
        """
        CREATE TABLE platform_preferences (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            display_time_zone TEXT NOT NULL CHECK (octet_length(display_time_zone) BETWEEN 1 AND 64),
            updated_at_utc TEXT
        ) STRICT, WITHOUT ROWID;
        """,
        """
        INSERT INTO platform_preferences (id, display_time_zone, updated_at_utc)
        VALUES (1, 'Local', NULL);
        """,
    ];
}
