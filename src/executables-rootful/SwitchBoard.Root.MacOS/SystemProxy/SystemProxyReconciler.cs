using System.Text.Json;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.MacOS.SystemProxy;

public sealed class SystemProxyReconciler(ISystemProxyBackend backend, RootFilesystem files)
{
    private const string StateDirectory = "/Library/Application Support/SwitchBoard/state";
    public const string JournalPath = StateDirectory + "/system-proxy-journal.json";
    private const int SchemaVersion = 1;
    private const int MaxJournalBytes = 4 * 1024 * 1024;
    private const int MaxServices = 256;
    private const string Marker = "SwitchBoardGeneration";
    private const string Inactive = "__INACTIVE__";

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Never overwrite an outstanding recovery record or change preferences before its durable readback.
    public void Apply(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation, TimeProvider clock)
    {
        var applied = BuildSettings(httpPort, socksPort, bypassHosts, generation);
        backend.Lock();
        try
        {
            if (files.Exists(JournalPath))
            {
                throw new IOException("Restore the existing system proxy journal before applying a new generation.");
            }

            var services = backend.ListServices();
            if (services.Count is 0 or > MaxServices || services.Distinct().Count() != services.Count)
            {
                throw new IOException("Expected a bounded list of distinct network services.");
            }

            var entries = new List<ProxyJournalEntry>();
            foreach (var service in services)
            {
                var original = backend.ReadProxySettings(service);
                if (original?.Values.ContainsKey(Marker) == true)
                {
                    throw new IOException("Found an unjournaled proxy generation.");
                }

                entries.Add(new ProxyJournalEntry(service, original));
            }

            var journal = new SystemProxyJournal(SchemaVersion, generation, clock.GetUtcNow(), applied, entries.ToArray());
            files.EnsureStateDirectory(StateDirectory);
            Save(journal);
            foreach (var entry in entries)
            {
                backend.WriteProxySettings(entry.Service, Merge(entry.Original, applied));
            }

            backend.CommitAndApply();
            foreach (var entry in entries)
            {
                if (!Equal(Merge(entry.Original, applied), backend.ReadProxySettings(entry.Service)))
                {
                    throw new IOException("System proxy readback did not match the applied settings.");
                }
            }
        }
        finally
        {
            backend.Unlock();
        }
    }

    public SystemProxyRestoreReport Restore(TimeProvider clock)
    {
        backend.Lock();
        try
        {
            if (!files.Exists(JournalPath))
            {
                return new SystemProxyRestoreReport(0, [], []);
            }

            var journal = Read();
            var edits = new List<PreservedProxyEdit>();
            var pending = new Dictionary<ProxyService, ProxySettings?>();
            foreach (var entry in journal.Services)
            {
                try
                {
                    // Use the original identity even if the active network location has since changed.
                    var current = backend.ReadProxySettings(entry.Service);
                    var desired = Reconcile(entry, current, journal.Applied, edits);
                    if (!Equal(current, desired))
                    {
                        backend.WriteProxySettings(entry.Service, desired);
                    }

                    pending.Add(entry.Service, desired);
                }
                catch (IOException)
                {
                    // Keep this service for the next recovery attempt and continue with other services.
                }
            }

            if (pending.Count > 0)
            {
                // Also re-apply after an interrupted prior commit whose persisted values already match.
                backend.CommitAndApply();
            }

            var unresolved = new List<ProxyJournalEntry>();
            foreach (var entry in journal.Services)
            {
                try
                {
                    if (pending.TryGetValue(entry.Service, out var desired) && Equal(desired, backend.ReadProxySettings(entry.Service)))
                    {
                        continue;
                    }
                }
                catch (IOException)
                {
                    // A failed readback cannot retire an entry.
                }

                unresolved.Add(entry);
            }

            if (unresolved.Count == 0)
            {
                files.DeleteFileNoFollow(JournalPath);
                if (files.Exists(JournalPath))
                {
                    throw new IOException("Could not retire the system proxy journal.");
                }
            }
            else if (unresolved.Count != journal.Services.Length)
            {
                Save(journal with { Services = unresolved.ToArray(), WrittenAtUtc = clock.GetUtcNow() });
            }

            return new SystemProxyRestoreReport(journal.Services.Length - unresolved.Count, edits,
                unresolved.Select(entry => entry.Service).ToArray());
        }
        finally
        {
            backend.Unlock();
        }
    }

    private static ProxySettings BuildSettings(int? http, int? socks, IReadOnlyList<string> bypass, long generation)
    {
        if (generation < 0 || http is null && socks is null || http is < 1 or > 65535 || socks is < 1 or > 65535 ||
            bypass.Count > NetworkLimits.MaxBypassHosts ||
            bypass.Any(host => string.IsNullOrWhiteSpace(host) || host.Length > NetworkLimits.MaxHostLength || host.Any(char.IsControl)))
        {
            throw new ArgumentException("Invalid proxy generation, listener or bypass list.");
        }

        var hosts = new[] { "127.0.0.1", "localhost", "*.localhost", "::1" }.Union(bypass, StringComparer.OrdinalIgnoreCase).ToArray();
        if (hosts.Length > NetworkLimits.MaxBypassHosts)
        {
            throw new ArgumentException("Too many proxy bypass hosts.", nameof(bypass));
        }

        var values = new Dictionary<string, ProxyValue>(StringComparer.Ordinal)
        {
            [Marker] = new(Number: generation),
            ["ProxyAutoConfigEnable"] = new(Number: 0),
            ["ProxyAutoDiscoveryEnable"] = new(Number: 0),
            ["ExceptionsList"] = new(Strings: hosts),
        };
        AddListener("HTTP", http);
        AddListener("HTTPS", http);
        AddListener("SOCKS", socks);
        return new ProxySettings(values);

        void AddListener(string protocol, int? port)
        {
            values[protocol + "Enable"] = new(Number: port.HasValue ? 1 : 0);
            if (port.HasValue)
            {
                values[protocol + "Proxy"] = new(Text: "127.0.0.1");
                values[protocol + "Port"] = new(Number: port.Value);
            }
        }
    }

    private static ProxySettings Merge(ProxySettings? original, ProxySettings applied)
    {
        var values = Copy(original);
        values.Remove(Inactive);
        foreach (var (key, value) in applied.Values)
        {
            values[key] = value;
        }

        return new ProxySettings(values);
    }

    private static ProxySettings? Reconcile(ProxyJournalEntry entry, ProxySettings? current,
        ProxySettings applied, List<PreservedProxyEdit> edits)
    {
        var values = Copy(current);
        foreach (var key in applied.Values.Keys.Append(Inactive))
        {
            var before = entry.Original?.Values.GetValueOrDefault(key);
            var now = values.GetValueOrDefault(key);
            var written = applied.Values.GetValueOrDefault(key);
            if (Same(before, now))
            {
                continue;
            }

            if (!Same(written, now))
            {
                edits.Add(new PreservedProxyEdit(entry.Service, key));
                continue;
            }

            if (before is null)
            {
                values.Remove(key);
            }
            else
            {
                values[key] = before;
            }
        }

        return values.Count == 0 && (entry.Original is null || current is null) ? null : new ProxySettings(values);
    }

    private static Dictionary<string, ProxyValue> Copy(ProxySettings? settings) =>
        settings is null ? new(StringComparer.Ordinal) : new(settings.Values, StringComparer.Ordinal);

    private static bool Same(ProxyValue? left, ProxyValue? right) => left is null ? right is null : left.SameAs(right);

    private static bool Equal(ProxySettings? left, ProxySettings? right) =>
        left is null ? right is null : right is not null && left.Values.Count == right.Values.Count &&
        left.Values.All(pair => pair.Value.SameAs(right.Values.GetValueOrDefault(pair.Key)));

    private void Save(SystemProxyJournal journal)
    {
        Validate(journal);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(journal, SystemProxyJournalJsonContext.Default.SystemProxyJournal);
        if (bytes.Length > MaxJournalBytes)
        {
            throw new IOException("System proxy journal exceeds its limit.");
        }

        files.PlaceFileAtomically(JournalPath, bytes);
    }

    private SystemProxyJournal Read()
    {
        if (!files.VerifyRegularFile(JournalPath))
        {
            throw new IOException("Invalid system proxy journal permissions.");
        }

        var bytes = files.ReadFileBounded(JournalPath, MaxJournalBytes);
        try
        {
            var journal = JsonSerializer.Deserialize(bytes, SystemProxyJournalJsonContext.Default.SystemProxyJournal)
                ?? throw new IOException("Empty system proxy journal.");
            Validate(journal);
            return journal;
        }
        catch (JsonException)
        {
            throw new IOException("Malformed system proxy journal.");
        }
    }

    private static void Validate(SystemProxyJournal journal)
    {
        if (journal.SchemaVersion != SchemaVersion || journal.WrittenAtUtc.Offset != TimeSpan.Zero ||
            journal.Services.Length is 0 or > MaxServices ||
            journal.Services.Any(entry => entry is null || string.IsNullOrWhiteSpace(entry.Service.LocationId) ||
                string.IsNullOrWhiteSpace(entry.Service.ServiceId) || entry.Original?.Values.Any(pair =>
                    pair.Key is "__LINK__" or Marker || pair.Value is null || !pair.Value.IsValid) == true) ||
            journal.Services.Select(entry => entry.Service).Distinct().Count() != journal.Services.Length ||
            journal.Applied.Values.Any(pair => pair.Value is null || !pair.Value.IsValid))
        {
            throw new IOException("Invalid system proxy journal.");
        }

        var values = journal.Applied.Values;
        try
        {
            var expected = BuildSettings(checked((int?)values.GetValueOrDefault("HTTPPort")?.Number),
                checked((int?)values.GetValueOrDefault("SOCKSPort")?.Number),
                values.GetValueOrDefault("ExceptionsList")?.Strings ?? [], journal.Generation);
            if (!Equal(expected, journal.Applied))
            {
                throw new IOException("Unexpected managed proxy keys.");
            }
        }
        catch (Exception error) when (error is ArgumentException or OverflowException)
        {
            throw new IOException("Invalid managed proxy settings.");
        }
    }
}
