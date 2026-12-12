using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Machine.Persistence;

/// <summary>The daemon keeps one approved baseline, replaced in full on each approval.</summary>
public sealed class MachineStoreMigration : IStoreMigration
{
    public string OwnerName => "Machine";

    public int TargetVersion => 1;

    public IReadOnlyList<string> Statements { get; } =
    [
        """
        CREATE TABLE machine_baseline_meta (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            baseline_id TEXT NOT NULL CHECK (octet_length(baseline_id) = 36),
            updated_at_utc TEXT NOT NULL
        ) STRICT;
        """,
        """
        CREATE TABLE machine_baseline_sets (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            watched_set INTEGER NOT NULL UNIQUE CHECK (watched_set BETWEEN 1 AND 8),
            approved_at_utc TEXT NOT NULL,
            approved_by TEXT NOT NULL CHECK (octet_length(approved_by) BETWEEN 1 AND 512),
            approved_on_macos TEXT CHECK (approved_on_macos IS NULL OR octet_length(approved_on_macos) <= 64)
        ) STRICT;
        """,
        """
        CREATE TABLE machine_baseline_members (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            set_id TEXT NOT NULL REFERENCES machine_baseline_sets(id) ON DELETE CASCADE CHECK (octet_length(set_id) = 36),
            member_identity TEXT NOT NULL CHECK (octet_length(member_identity) BETWEEN 1 AND 2048),
            fingerprint TEXT NOT NULL CHECK (octet_length(fingerprint) = 64),
            UNIQUE (set_id, member_identity)
        ) STRICT;
        """,
    ];
}
