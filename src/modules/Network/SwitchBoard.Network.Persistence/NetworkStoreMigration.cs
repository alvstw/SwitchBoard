using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Network.Persistence;

public sealed class NetworkStoreMigration : IStoreMigration
{
    public string OwnerName => "Network";
    public int TargetVersion => 1;

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Each live reference must match both the owner kind and identity of its immutable version.
    public IReadOnlyList<string> Statements { get; } =
    [
        """
        CREATE TABLE cfg_engine_settings (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            config_id TEXT NOT NULL CHECK (octet_length(config_id) = 36),
            schema_version INTEGER NOT NULL CHECK (schema_version = 1),
            traffic_mode INTEGER NOT NULL CHECK (traffic_mode IN (1, 2)),
            guard_mode INTEGER NOT NULL CHECK (guard_mode IN (1, 2)),
            guard_fault_policy INTEGER NOT NULL CHECK (guard_fault_policy IN (1, 2)),
            fault_release_timeout_sec INTEGER NOT NULL CHECK (fault_release_timeout_sec BETWEEN 5 AND 3600),
            block_ipv6_when_engine_ipv6_disabled INTEGER NOT NULL CHECK (block_ipv6_when_engine_ipv6_disabled IN (0, 1)),
            system_proxy_bypass_json TEXT NOT NULL CHECK (octet_length(system_proxy_bypass_json) <= 16384),
            basic_json TEXT NOT NULL CHECK (octet_length(basic_json) <= 16384),
            profile_json TEXT NOT NULL CHECK (octet_length(profile_json) <= 2048),
            tunnel_json TEXT NOT NULL CHECK (octet_length(tunnel_json) <= 32768),
            dns_json TEXT NOT NULL CHECK (octet_length(dns_json) <= 32768),
            sniffer_json TEXT NOT NULL CHECK (octet_length(sniffer_json) <= 16384),
            updated_at_utc TEXT NOT NULL
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_secrets (
            secret_id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(secret_id) = 36),
            owner_kind TEXT NOT NULL CHECK (owner_kind IN ('exit', 'proxy_provider', 'rule_provider')),
            owner_id TEXT NOT NULL CHECK (octet_length(owner_id) = 36),
            payload_json TEXT NOT NULL CHECK (octet_length(payload_json) <= 16384),
            created_at_utc TEXT NOT NULL,
            UNIQUE (secret_id, owner_kind, owner_id)
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_exits (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            sort_order INTEGER NOT NULL CHECK (sort_order >= 0) UNIQUE,
            name TEXT NOT NULL UNIQUE,
            protocol INTEGER NOT NULL CHECK (protocol BETWEEN 1 AND 9),
            server TEXT NOT NULL,
            port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
            udp INTEGER NOT NULL CHECK (udp IN (0, 1)),
            exclude_from_auto_probe INTEGER NOT NULL CHECK (exclude_from_auto_probe IN (0, 1)),
            typed_options_json TEXT NOT NULL CHECK (octet_length(typed_options_json) <= 4194304),
            secret_id TEXT CHECK (secret_id IS NULL OR octet_length(secret_id) = 36),
            secret_owner_kind TEXT NOT NULL CHECK (secret_owner_kind = 'exit'),
            FOREIGN KEY (secret_id, secret_owner_kind, id)
                REFERENCES cfg_secrets(secret_id, owner_kind, owner_id) ON DELETE RESTRICT
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_proxy_providers (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            sort_order INTEGER NOT NULL CHECK (sort_order >= 0) UNIQUE,
            name TEXT NOT NULL UNIQUE,
            source_kind TEXT NOT NULL CHECK (source_kind IN ('remote', 'local_file')),
            local_file_path TEXT,
            refresh_interval_sec INTEGER,
            health_check_url TEXT,
            health_check_interval_sec INTEGER,
            health_check_lazy INTEGER NOT NULL CHECK (health_check_lazy IN (0, 1)),
            secret_id TEXT CHECK (secret_id IS NULL OR octet_length(secret_id) = 36),
            secret_owner_kind TEXT NOT NULL CHECK (secret_owner_kind = 'proxy_provider'),
            FOREIGN KEY (secret_id, secret_owner_kind, id)
                REFERENCES cfg_secrets(secret_id, owner_kind, owner_id) ON DELETE RESTRICT
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_proxy_groups (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            sort_order INTEGER NOT NULL CHECK (sort_order >= 0) UNIQUE,
            name TEXT NOT NULL UNIQUE,
            kind INTEGER NOT NULL CHECK (kind IN (1, 2, 3, 4)),
            proxies_json TEXT NOT NULL CHECK (octet_length(proxies_json) <= 4194304),
            use_providers_json TEXT NOT NULL CHECK (octet_length(use_providers_json) <= 4194304),
            health_check_url TEXT,
            health_check_interval_sec INTEGER,
            health_check_timeout_ms INTEGER,
            lazy INTEGER NOT NULL CHECK (lazy IN (0, 1)),
            load_balance_strategy TEXT
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_rule_providers (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            sort_order INTEGER NOT NULL CHECK (sort_order >= 0) UNIQUE,
            name TEXT NOT NULL UNIQUE,
            source_kind TEXT NOT NULL CHECK (source_kind IN ('remote', 'local_file')),
            local_file_path TEXT,
            refresh_interval_sec INTEGER,
            behavior INTEGER NOT NULL CHECK (behavior IN (1, 2, 3)),
            format TEXT NOT NULL CHECK (format IN ('structured', 'plain_text', 'binary')),
            secret_id TEXT CHECK (secret_id IS NULL OR octet_length(secret_id) = 36),
            secret_owner_kind TEXT NOT NULL CHECK (secret_owner_kind = 'rule_provider'),
            FOREIGN KEY (secret_id, secret_owner_kind, id)
                REFERENCES cfg_secrets(secret_id, owner_kind, owner_id) ON DELETE RESTRICT
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_routing_rules (
            id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(id) = 36),
            sort_order INTEGER NOT NULL CHECK (sort_order >= 0) UNIQUE,
            rule_json TEXT NOT NULL CHECK (octet_length(rule_json) <= 4194304)
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_revisions (
            revision_no INTEGER PRIMARY KEY NOT NULL CHECK (revision_no >= 1),
            canonical_snapshot_json TEXT NOT NULL CHECK (octet_length(canonical_snapshot_json) <= 4194304),
            compiled_sha256 TEXT NOT NULL CHECK (octet_length(compiled_sha256) = 64),
            requires_restart INTEGER NOT NULL CHECK (requires_restart IN (0, 1)),
            created_by TEXT NOT NULL CHECK (octet_length(created_by) BETWEEN 1 AND 128),
            summary TEXT NOT NULL CHECK (octet_length(summary) <= 256),
            created_at_utc TEXT NOT NULL,
            materialized_on_root INTEGER NOT NULL CHECK (materialized_on_root IN (0, 1))
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_revision_state (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            last_revision_no INTEGER NOT NULL CHECK (last_revision_no >= 0),
            active_revision_no INTEGER REFERENCES cfg_revisions(revision_no),
            previous_good_revision_no INTEGER REFERENCES cfg_revisions(revision_no),
            CHECK (active_revision_no IS NULL OR previous_good_revision_no IS NULL OR active_revision_no <> previous_good_revision_no)
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_apply_operations (
            operation_id TEXT PRIMARY KEY NOT NULL CHECK (octet_length(operation_id) = 36),
            candidate_revision_no INTEGER NOT NULL REFERENCES cfg_revisions(revision_no),
            expected_active_revision_no INTEGER CHECK (expected_active_revision_no IS NULL OR expected_active_revision_no >= 1),
            outcome TEXT NOT NULL CHECK (outcome IN ('Pending', 'Committed', 'Rejected', 'RolledBack', 'RollbackFailed')),
            started_at_utc TEXT NOT NULL,
            completed_at_utc TEXT,
            detail TEXT CHECK (detail IS NULL OR octet_length(detail) <= 512),
            CHECK ((outcome = 'Pending' AND completed_at_utc IS NULL) OR (outcome <> 'Pending' AND completed_at_utc IS NOT NULL))
        ) STRICT;
        """,
        """
        CREATE TABLE cfg_operation_request_keys (
            caller_identifier TEXT NOT NULL CHECK (octet_length(caller_identifier) BETWEEN 1 AND 128),
            client_request_key TEXT NOT NULL CHECK (octet_length(client_request_key) BETWEEN 1 AND 128),
            operation_id TEXT NOT NULL REFERENCES cfg_apply_operations(operation_id) ON DELETE CASCADE
                CHECK (octet_length(operation_id) = 36),
            request_payload_digest TEXT NOT NULL CHECK (octet_length(request_payload_digest) = 64),
            created_at_utc TEXT NOT NULL,
            PRIMARY KEY (caller_identifier, client_request_key)
        ) STRICT;
        """,
        "CREATE INDEX cfg_operation_request_keys_by_operation ON cfg_operation_request_keys(operation_id, created_at_utc);",
        """
        CREATE TABLE network_recovery_state (
            id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
            policy_id TEXT NOT NULL CHECK (octet_length(policy_id) = 36),
            recovery_mode INTEGER NOT NULL CHECK (recovery_mode IN (1, 2, 3)),
            circuit_tripped INTEGER NOT NULL CHECK (circuit_tripped IN (0, 1)),
            action_timestamps_utc_json TEXT NOT NULL CHECK (octet_length(action_timestamps_utc_json) <= 4096),
            updated_at_utc TEXT NOT NULL
        ) STRICT;
        """,
        """
        CREATE TABLE network_materialized_assets (
            asset_kind TEXT NOT NULL CHECK (asset_kind IN ('geodata', 'proxy_provider', 'rule_provider')),
            name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
            sha256 TEXT NOT NULL CHECK (octet_length(sha256) = 64),
            size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
            source_pinned_version TEXT CHECK (source_pinned_version IS NULL OR octet_length(source_pinned_version) <= 128),
            promoted_at_utc TEXT NOT NULL,
            PRIMARY KEY (asset_kind, name)
        ) STRICT;
        """,
        "INSERT INTO cfg_revision_state (id, last_revision_no, active_revision_no, previous_good_revision_no) VALUES (1, 0, NULL, NULL);"
    ];
}
