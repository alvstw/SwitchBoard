using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

public sealed class PlatformStoreMigration : IStoreMigration
{
    public string OwnerName => "Platform";

    public int TargetVersion => 1;

    public IReadOnlyList<string> Statements { get; } =
    [
        """
        CREATE TABLE access_tokens (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            label TEXT NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 512),
            token_hash TEXT NOT NULL UNIQUE CHECK (octet_length(token_hash) = 64),
            permission INTEGER NOT NULL CHECK (permission IN (1, 2, 3)),
            created_at_utc TEXT NOT NULL,
            expires_at_utc TEXT,
            revoked_at_utc TEXT
        ) STRICT;
        """,
        "CREATE INDEX access_tokens_active ON access_tokens(expires_at_utc) WHERE revoked_at_utc IS NULL;",
        """
        CREATE TABLE audit_state (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            tip_sequence INTEGER NOT NULL CHECK (tip_sequence >= 0),
            tip_digest TEXT NOT NULL CHECK (octet_length(tip_digest) = 64),
            dropped_within_floor_count INTEGER NOT NULL CHECK (dropped_within_floor_count >= 0),
            last_dropped_sequence INTEGER CHECK (last_dropped_sequence IS NULL OR last_dropped_sequence >= 1),
            last_dropped_digest TEXT CHECK (last_dropped_digest IS NULL OR octet_length(last_dropped_digest) = 64),
            last_anchored_sequence INTEGER CHECK (last_anchored_sequence IS NULL OR last_anchored_sequence >= 0)
        ) STRICT, WITHOUT ROWID;
        """,
        """
        INSERT INTO audit_state (id, tip_sequence, tip_digest, dropped_within_floor_count,
                                 last_dropped_sequence, last_dropped_digest, last_anchored_sequence)
        VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000', 0, NULL, NULL, NULL);
        """,
        """
        CREATE TABLE audit_entries (
            sequence INTEGER PRIMARY KEY NOT NULL CHECK (sequence >= 1),
            id TEXT NOT NULL UNIQUE CHECK (octet_length(id) = 36),
            occurred_at_utc TEXT NOT NULL,
            actor TEXT NOT NULL CHECK (octet_length(actor) BETWEEN 1 AND 512),
            action_kind INTEGER NOT NULL CHECK (action_kind >= 1),
            target TEXT NOT NULL CHECK (octet_length(target) BETWEEN 1 AND 1024),
            succeeded INTEGER NOT NULL CHECK (succeeded IN (0, 1)),
            detail TEXT CHECK (detail IS NULL OR octet_length(detail) <= 2048),
            previous_digest TEXT NOT NULL CHECK (octet_length(previous_digest) = 64),
            entry_digest TEXT NOT NULL CHECK (octet_length(entry_digest) = 64)
        ) STRICT, WITHOUT ROWID;
        """,
        """
        CREATE TABLE fsm_transitions (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            machine_name TEXT NOT NULL CHECK (octet_length(machine_name) BETWEEN 1 AND 128),
            from_state TEXT NOT NULL,
            event_name TEXT NOT NULL,
            to_state TEXT NOT NULL,
            at_utc TEXT NOT NULL,
            accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
            operation_id INTEGER NOT NULL,
            engine_generation INTEGER NOT NULL,
            detail TEXT CHECK (detail IS NULL OR octet_length(detail) <= 1024)
        ) STRICT;
        """,
        "CREATE INDEX fsm_transitions_recent ON fsm_transitions(at_utc, id);",
        "CREATE INDEX fsm_transitions_machine ON fsm_transitions(machine_name, at_utc, id);",
    ];
}
