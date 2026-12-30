using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using static SwitchBoard.Network.Contracts.Configuration.NetworkLimits;

namespace SwitchBoard.Network.Persistence;

internal static class LiveConfiguration
{
    private static CanonicalConfigJsonContext Json => CanonicalConfigJsonContext.Default;

    internal static NetworkConfiguration? Load(SqliteStoreConnection db)
    {
        using var row = db.Prepare("""
            SELECT config_id, schema_version, traffic_mode, guard_mode, guard_fault_policy, fault_release_timeout_sec,
                   block_ipv6_when_engine_ipv6_disabled, system_proxy_bypass_json, basic_json, profile_json, tunnel_json,
                   dns_json, sniffer_json, updated_at_utc
            FROM cfg_engine_settings WHERE id = 1
            """);
        using var active = db.Prepare("""
            SELECT s.active_revision_no, r.canonical_snapshot_json FROM cfg_revision_state s
            LEFT JOIN cfg_revisions r ON r.revision_no = s.active_revision_no WHERE s.id = 1
            """);
        if (!active.Read())
        {
            throw new InvalidDataException();
        }
        if (!row.Read())
        {
            return active.IsNull(0) ? null : throw new InvalidDataException();
        }
        _ = row.Utc(13);
        var snapshot = new ConfigSnapshot(row.Id(0), row.Int(1),
            new((TrafficMode)row.Int(2), (GuardMode)row.Int(3), (GuardFaultPolicy)row.Int(4),
                TimeSpan.FromSeconds(row.Int(5)), row.Bool(6), Decode(row, 7, Json.StringArray)),
            Decode(row, 8, Json.BasicFields), Decode(row, 9, Json.ProfileFields), Decode(row, 10, Json.TunnelFields),
            Decode(row, 11, Json.DnsFields), Decode(row, 12, Json.SnifferFields),
            Rows<ExitFields>(db, """
                SELECT id, sort_order, name, protocol, server, port, udp, exclude_from_auto_probe, typed_options_json,
                       secret_id FROM cfg_exits ORDER BY sort_order
                """, MaxExits, r => new(r.Id(0), r.Text(2), (ExitProtocol)r.Int(3), r.Text(4), r.Int(5),
                    r.Bool(6), r.Bool(7), JsonElement.Parse(r.Text(8)), r.OptionalId(9))),
            Rows<ProxyProviderFields>(db, """
                SELECT id, sort_order, name, source_kind, local_file_path, refresh_interval_sec, health_check_url,
                       health_check_interval_sec, health_check_lazy, secret_id FROM cfg_proxy_providers ORDER BY sort_order
                """, MaxProxyProviders, r => new(r.Id(0), r.Text(2), ParseSource(r.Text(3)), r.OptionalText(4),
                    r.OptionalInt(5), r.OptionalText(6), r.OptionalInt(7), r.Bool(8), r.OptionalId(9))),
            Rows<RuleProviderFields>(db, """
                SELECT id, sort_order, name, source_kind, local_file_path, refresh_interval_sec, behavior, format, secret_id
                FROM cfg_rule_providers ORDER BY sort_order
                """, MaxRuleProviders, r => new(r.Id(0), r.Text(2), ParseSource(r.Text(3)), r.OptionalText(4),
                    r.OptionalInt(5), (RuleSetBehavior)r.Int(6), ParseFormat(r.Text(7)), r.OptionalId(8))),
            Rows<GroupFields>(db, """
                SELECT id, sort_order, name, kind, proxies_json, use_providers_json, health_check_url,
                       health_check_interval_sec, health_check_timeout_ms, lazy, load_balance_strategy
                FROM cfg_proxy_groups ORDER BY sort_order
                """, MaxProxyGroups, r => new(r.Id(0), r.Text(2), (ProxyGroupKind)r.Int(3),
                    Decode(r, 4, Json.StringArray), Decode(r, 5, Json.StringArray), r.OptionalText(6),
                    r.OptionalInt(7), r.OptionalInt(8), r.Bool(9), r.OptionalText(10))),
            Rows(db, "SELECT id, sort_order, rule_json FROM cfg_routing_rules ORDER BY sort_order",
                MaxRules, r => Decode(r, 2, Json.RuleFields)));

        var configuration = StoredValue.Require(CanonicalConfigJsonCodec.RestoreStored(snapshot));
        if (CanonicalConfigJsonCodec.Serialize(configuration) != active.Text(1))
        {
            throw new InvalidDataException();
        }
        return configuration;
    }

    private static T Decode<T>(SqliteStatement row, int index, JsonTypeInfo<T> type) where T : class =>
        JsonSerializer.Deserialize(row.Text(index), type) ?? throw new JsonException();

    private static T[] Rows<T>(SqliteStoreConnection db, string sql, int cap, Func<SqliteStatement, T> map)
    {
        using var rows = db.Prepare(sql);
        var records = new List<T>();
        while (rows.Read())
        {
            _ = rows.Id(0);
            if (records.Count == cap || rows.Int(1) != records.Count)
            {
                throw new InvalidDataException();
            }
            records.Add(map(rows));
        }
        return records.ToArray();
    }

    // Check representability before submitting to Root. No lossy rounding or oversized sections at promotion.
    internal static string[] Sections(ConfigSnapshot c)
    {
        if (c.Traffic.GuardFaultReleaseTimeout.Ticks % TimeSpan.TicksPerSecond != 0
            || c.Exits.Length > MaxExits || c.ProxyProviders.Length > MaxProxyProviders
            || c.ProxyGroups.Length > MaxProxyGroups || c.RuleProviders.Length > MaxRuleProviders || c.Rules.Length > MaxRules
            || c.Exits.DistinctBy(x => x.Id).Count() != c.Exits.Length
            || c.ProxyProviders.DistinctBy(x => x.Id).Count() != c.ProxyProviders.Length
            || c.RuleProviders.DistinctBy(x => x.Id).Count() != c.RuleProviders.Length
            || c.ProxyGroups.DistinctBy(x => x.Id).Count() != c.ProxyGroups.Length)
        {
            throw new InvalidDataException();
        }
        return
        [
            Encode(c.Traffic.SystemProxyBypassHosts, Json.StringArray, 16384),
            Encode(c.Basic, Json.BasicFields, 16384),
            Encode(c.Profile, Json.ProfileFields, 2048),
            Encode(c.Tunnel, Json.TunnelFields, 32768),
            Encode(c.Dns, Json.DnsFields, 32768),
            Encode(c.Sniffer, Json.SnifferFields, 16384)
        ];
    }

    private static string Encode<T>(T value, JsonTypeInfo<T> type, int limit)
    {
        var json = JsonSerializer.Serialize(value, type);
        return StoredValue.Utf8.GetByteCount(json) <= limit ? json : throw new InvalidDataException();
    }

    internal static void Replace(SqliteStoreConnection db, NetworkConfiguration configuration, DateTimeOffset utc)
    {
        var c = ConfigSnapshot.Capture(configuration);
        var sections = Sections(c);
        var t = c.Traffic;
        db.Execute("DELETE FROM cfg_engine_settings");
        db.Execute("DELETE FROM cfg_exits");
        db.Execute("DELETE FROM cfg_proxy_providers");
        db.Execute("DELETE FROM cfg_proxy_groups");
        db.Execute("DELETE FROM cfg_rule_providers");
        db.Execute("DELETE FROM cfg_routing_rules");
        db.Execute("""
            INSERT INTO cfg_engine_settings (id, config_id, schema_version, traffic_mode, guard_mode,
                guard_fault_policy, fault_release_timeout_sec, block_ipv6_when_engine_ipv6_disabled,
                system_proxy_bypass_json, basic_json, profile_json, tunnel_json, dns_json, sniffer_json, updated_at_utc)
            VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, c.ConfigId, c.SchemaVersion, (int)t.Mode, (int)t.GuardMode, (int)t.GuardFaultPolicy,
            (int)t.GuardFaultReleaseTimeout.TotalSeconds, t.BlockIpv6WhenEngineIpv6Disabled,
            sections[0], sections[1], sections[2], sections[3], sections[4], sections[5], utc);

        using var exits = db.Prepare("""
            INSERT INTO cfg_exits (id, sort_order, name, protocol, server, port, udp, exclude_from_auto_probe,
                typed_options_json, secret_id, secret_owner_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'exit')
            """);
        foreach (var (i, e) in c.Exits.Index())
        {
            exits.Execute(e.Id, i, e.Name, (int)e.Protocol, e.Server, e.Port, e.Udp, e.ExcludeFromAutoProbe,
                e.Options.GetRawText(), e.SecretId);
        }
        using var proxies = db.Prepare("""
            INSERT INTO cfg_proxy_providers (id, sort_order, name, source_kind, local_file_path, refresh_interval_sec,
                health_check_url, health_check_interval_sec, health_check_lazy, secret_id, secret_owner_kind)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'proxy_provider')
            """);
        foreach (var (i, p) in c.ProxyProviders.Index())
        {
            proxies.Execute(p.Id, i, p.Name, Source(p.SourceKind), p.LocalFilePath, p.RefreshIntervalSeconds,
                p.HealthCheckUrl, p.HealthCheckIntervalSeconds, p.HealthCheckLazy, p.SecretId);
        }
        using var providers = db.Prepare("""
            INSERT INTO cfg_rule_providers (id, sort_order, name, source_kind, local_file_path, refresh_interval_sec,
                behavior, format, secret_id, secret_owner_kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'rule_provider')
            """);
        foreach (var (i, p) in c.RuleProviders.Index())
        {
            providers.Execute(p.Id, i, p.Name, Source(p.SourceKind), p.LocalFilePath, p.RefreshIntervalSeconds,
                (int)p.Behavior, Format(p.Format), p.SecretId);
        }
        using var groups = db.Prepare("""
            INSERT INTO cfg_proxy_groups (id, sort_order, name, kind, proxies_json, use_providers_json, health_check_url,
                health_check_interval_sec, health_check_timeout_ms, lazy, load_balance_strategy)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """);
        foreach (var (i, g) in c.ProxyGroups.Index())
        {
            groups.Execute(g.Id, i, g.Name, (int)g.Kind, JsonSerializer.Serialize(g.Proxies, Json.StringArray),
                JsonSerializer.Serialize(g.UseProviders, Json.StringArray), g.HealthCheckUrl, g.HealthCheckIntervalSeconds,
                g.HealthCheckTimeoutMs, g.Lazy, g.LoadBalanceStrategy);
        }
        using var rules = db.Prepare("INSERT INTO cfg_routing_rules (id, sort_order, rule_json) VALUES (?, ?, ?)");
        foreach (var (i, rule) in c.Rules.Index())
        {
            // RoutingRule is a value in the aggregate. Only the ordered live row needs a key.
            rules.Execute(EntityId.NewGuidV7(utc), i, JsonSerializer.Serialize(rule, Json.RuleFields));
        }
    }

    private static string Source(ProviderSourceKind kind) => kind switch
    {
        ProviderSourceKind.Remote => "remote",
        ProviderSourceKind.LocalFile => "local_file",
        _ => throw new InvalidDataException()
    };

    private static ProviderSourceKind ParseSource(string value) => value switch
    {
        "remote" => ProviderSourceKind.Remote,
        "local_file" => ProviderSourceKind.LocalFile,
        _ => throw new InvalidDataException()
    };

    private static string Format(RuleSetFormat format) => format switch
    {
        RuleSetFormat.Structured => "structured",
        RuleSetFormat.PlainText => "plain_text",
        RuleSetFormat.Binary => "binary",
        _ => throw new InvalidDataException()
    };

    private static RuleSetFormat ParseFormat(string value) => value switch
    {
        "structured" => RuleSetFormat.Structured,
        "plain_text" => RuleSetFormat.PlainText,
        "binary" => RuleSetFormat.Binary,
        _ => throw new InvalidDataException()
    };
}
