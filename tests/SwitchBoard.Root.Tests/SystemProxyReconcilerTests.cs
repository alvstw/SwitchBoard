using System.Text.Json;
using SwitchBoard.Root.MacOS.SystemProxy;

namespace SwitchBoard.Root.Tests;

public sealed class SystemProxyReconcilerTests : IDisposable
{
    private static readonly ProxyService Wifi = new("office", "wifi");
    private static readonly ProxyService Ethernet = new("office", "ethernet");
    private static readonly FixedClock Clock = new();
    private readonly RootTestDirectory _sandbox = new();
    private readonly Backend _backend = new();
    private SystemProxyReconciler Reconciler => new(_backend, _sandbox.Files);
    private bool HasJournal => _sandbox.Files.Exists(SystemProxyReconciler.JournalPath);

    public void Dispose() => _sandbox.Dispose();

    private void Apply() => Reconciler.Apply(8080, 1080, ["example.invalid", "LOCALHOST"], 17, Clock);

    private JsonElement Journal()
    {
        using var document = JsonDocument.Parse(_sandbox.Files.ReadFileBounded(SystemProxyReconciler.JournalPath, 65536));
        return document.RootElement.Clone();
    }

    private static ProxySettings Original() => new(new()
    {
        ["HTTPEnable"] = new(Number: 0),
        ["HTTPProxy"] = new(Text: "proxy.example.invalid"),
        ["HTTPPort"] = new(Number: 3128),
        ["ExceptionsList"] = new(Strings: []),
        ["__INACTIVE__"] = new(Number: 1),
        ["Other"] = new(PropertyList: [1, 2, 3]),
    });

    [Fact]
    public void ApplyJournalsEveryOriginalBeforeFirstWriteThenChecksCommittedSettings()
    {
        _backend.Services[Wifi] = Original();
        _backend.Services[Ethernet] = null;
        _backend.BeforeWrite = service =>
        {
            Assert.True(_sandbox.Files.VerifyRegularFile(SystemProxyReconciler.JournalPath));
            var journal = Journal();
            Assert.Equal(17, journal.GetProperty("generation").GetInt64());
            Assert.Equal(Clock.GetUtcNow(), journal.GetProperty("writtenAtUtc").GetDateTimeOffset());
            var entries = journal.GetProperty("services");
            Assert.Equal(2, entries.GetArrayLength());
            var original = entries[0].GetProperty("original").GetProperty("values");
            Assert.Equal(0, original.GetProperty("HTTPEnable").GetProperty("number").GetInt32());
            Assert.Equal(3128, original.GetProperty("HTTPPort").GetProperty("number").GetInt32());
            Assert.Empty(original.GetProperty("ExceptionsList").GetProperty("strings").EnumerateArray());
            Assert.False(original.TryGetProperty("SOCKSPort", out _));
            Assert.Equal(JsonValueKind.Null, entries[1].GetProperty("original").ValueKind);
        };

        Apply();

        Assert.Equal(1, _backend.Commits);
        Assert.Equal([Wifi, Ethernet], _backend.ReadBack);
        Assert.False(_backend.Locked);
        foreach (var settings in _backend.Services.Values)
        {
            var values = Assert.IsType<ProxySettings>(settings).Values;
            Assert.Equal(17, values["SwitchBoardGeneration"].Number);
            Assert.Equal(0, values["ProxyAutoConfigEnable"].Number);
            Assert.Equal(0, values["ProxyAutoDiscoveryEnable"].Number);
            Assert.False(values.ContainsKey("__INACTIVE__"));
            foreach (var protocol in new[] { "HTTP", "HTTPS", "SOCKS" })
            {
                Assert.Equal(1, values[protocol + "Enable"].Number);
                Assert.Equal("127.0.0.1", values[protocol + "Proxy"].Text);
                Assert.Equal(protocol == "SOCKS" ? 1080 : 8080, values[protocol + "Port"].Number);
            }

            var exceptions = Assert.IsType<string[]>(values["ExceptionsList"].Strings);
            Assert.Equal(["127.0.0.1", "localhost", "*.localhost", "::1", "example.invalid"], exceptions);
        }

        Assert.Equal(new byte[] { 1, 2, 3 }, _backend.Services[Wifi]!.Values["Other"].PropertyList);
    }

    [Fact]
    public void RestoreDistinguishesAbsentDictionaryEmptyDictionaryAndPresentValues()
    {
        var empty = new ProxyService("office", "usb");
        _backend.Services[Wifi] = Original();
        _backend.Services[Ethernet] = null;
        _backend.Services[empty] = new(new());
        Apply();

        var report = Reconciler.Restore(Clock);

        Assert.Equal(3, report.RestoredCount);
        Assert.Empty(report.PreservedAdminEdits);
        Assert.Empty(report.UnresolvedServices);
        AssertOriginal(_backend.Services[Wifi]);
        Assert.Null(_backend.Services[Ethernet]);
        Assert.Empty(_backend.Services[empty]!.Values);
        Assert.False(HasJournal);
        Assert.Equal(2, _backend.Commits);
    }

    [Theory]
    [InlineData("HTTPPort")]
    [InlineData("ExceptionsList")]
    public void RestorePreservesAdministratorChangeAndRevertsOtherManagedKeys(string key)
    {
        _backend.Services[Wifi] = Original();
        Apply();
        var current = _backend.Services[Wifi]!.Values;
        current[key] = key == "HTTPPort" ? new(Number: 9191) : new(Strings: ["admin.example.invalid"]);
        current["Unmanaged"] = new(Text: "leave alone");

        var report = Reconciler.Restore(Clock);

        Assert.Equal(new PreservedProxyEdit(Wifi, key), Assert.Single(report.PreservedAdminEdits));
        Assert.Empty(report.UnresolvedServices);
        Assert.False(HasJournal);
        var restored = _backend.Services[Wifi]!.Values;
        Assert.Equal("leave alone", restored["Unmanaged"].Text);
        Assert.Equal(key == "HTTPPort" ? 9191 : 3128, restored["HTTPPort"].Number);
        Assert.Equal(key == "ExceptionsList" ? new[] { "admin.example.invalid" } : [], restored["ExceptionsList"].Strings);
        Assert.Equal("proxy.example.invalid", restored["HTTPProxy"].Text);
        Assert.Equal(0, restored["HTTPEnable"].Number);
        Assert.False(restored.ContainsKey("SOCKSPort"));
        Assert.False(restored.ContainsKey("SwitchBoardGeneration"));
    }

    [Fact]
    public void InterruptedApplyCanBeRestoredByANewReconcilerAndRepeatedWithoutWrites()
    {
        _backend.Services[Wifi] = Original();
        _backend.Services[Ethernet] = null;
        _backend.FailWrite = Ethernet;
        Assert.Throws<IOException>(Apply);
        Assert.False(_backend.Locked);
        Assert.Equal(8080, _backend.Services[Wifi]!.Values["HTTPPort"].Number);
        Assert.Null(_backend.Services[Ethernet]);
        Assert.True(HasJournal);
        _backend.FailWrite = null;
        Assert.Throws<IOException>(Apply);

        var report = Reconciler.Restore(Clock);
        Assert.Equal(2, report.RestoredCount);
        Assert.Empty(report.PreservedAdminEdits);
        Assert.Empty(report.UnresolvedServices);
        AssertOriginal(_backend.Services[Wifi]);
        Assert.Null(_backend.Services[Ethernet]);
        Assert.False(HasJournal);

        var writes = _backend.Writes.Count;
        Assert.Equal(0, Reconciler.Restore(Clock).RestoredCount);
        Assert.Equal(writes, _backend.Writes.Count);
        Assert.Equal(1, _backend.Commits);
    }

    [Fact]
    public void RestoreWithoutJournalLeavesExistingServiceAlone()
    {
        _backend.Services[Wifi] = Original();
        var report = Reconciler.Restore(Clock);
        Assert.Empty(report.UnresolvedServices);
        Assert.Empty(report.PreservedAdminEdits);
        Assert.Equal(0, report.RestoredCount);
        Assert.Empty(_backend.Writes);
        Assert.Equal(0, _backend.Commits);
        AssertOriginal(_backend.Services[Wifi]);
        Assert.False(HasJournal);
    }

    [Fact]
    public void FailedRestoreRetainsOnlyUnresolvedServiceAndRetriesWithoutRevisitingOthers()
    {
        _backend.Services[Wifi] = Original();
        _backend.Services[Ethernet] = null;
        Apply();
        _backend.FailWrite = Wifi;

        var partial = Reconciler.Restore(Clock);
        Assert.Equal(Wifi, Assert.Single(partial.UnresolvedServices));
        Assert.Equal(1, partial.RestoredCount);
        Assert.Null(_backend.Services[Ethernet]);
        var pending = Assert.Single(Journal().GetProperty("services").EnumerateArray());
        Assert.Equal("wifi", pending.GetProperty("service").GetProperty("serviceId").GetString());

        _backend.FailWrite = null;
        _backend.Services[Ethernet] = Original();
        _backend.Writes.Clear();
        var retry = Reconciler.Restore(Clock);
        Assert.Empty(retry.UnresolvedServices);
        Assert.Equal(1, retry.RestoredCount);
        Assert.Equal(Wifi, Assert.Single(_backend.Writes));
        AssertOriginal(_backend.Services[Wifi]);
        AssertOriginal(_backend.Services[Ethernet]);
        Assert.False(HasJournal);
    }

    [Fact]
    public void FailedReadbackKeepsJournalUntilTheCommittedStateCanBeConfirmed()
    {
        _backend.Services[Wifi] = Original();
        _backend.AfterCommit = () => _backend.Services[Wifi]!.Values.Remove("HTTPSPort");
        Assert.Throws<IOException>(Apply);
        Assert.True(HasJournal);

        _backend.AfterCommit = () => _backend.Services[Wifi]!.Values["HTTPPort"] = new(Number: 8080);
        Assert.Equal(Wifi, Assert.Single(Reconciler.Restore(Clock).UnresolvedServices));
        Assert.True(HasJournal);

        _backend.AfterCommit = null;
        Assert.Empty(Reconciler.Restore(Clock).UnresolvedServices);
        AssertOriginal(_backend.Services[Wifi]);
        Assert.False(HasJournal);
    }

    [Fact]
    public void LocationChangeRestoresByOriginalLocationAndServicePair()
    {
        var home = new ProxyService("home", "wifi");
        var other = new ProxyService("other", "wifi");
        _backend.Services[Wifi] = Original();
        _backend.Services[home] = null;
        Apply();
        var identities = Journal().GetProperty("services").EnumerateArray().Select(entry =>
        {
            var service = entry.GetProperty("service");
            return new ProxyService(service.GetProperty("locationId").GetString()!, service.GetProperty("serviceId").GetString()!);
        });
        Assert.Equal([Wifi, home], identities);

        _backend.Services[other] = Original();
        _backend.Visible = [other];
        _backend.Writes.Clear();
        var report = Reconciler.Restore(Clock);
        Assert.Empty(report.UnresolvedServices);
        Assert.Equal(2, report.RestoredCount);
        Assert.Equal([Wifi, home], _backend.Writes);
        AssertOriginal(_backend.Services[Wifi]);
        Assert.Null(_backend.Services[home]);
        AssertOriginal(_backend.Services[other]);
        Assert.False(HasJournal);
    }

    private static void AssertOriginal(ProxySettings? settings)
    {
        var values = Assert.IsType<ProxySettings>(settings).Values;
        Assert.Equal(Original().Values.Keys.Order(), values.Keys.Order());
        Assert.Equal(0, values["HTTPEnable"].Number);
        Assert.Equal("proxy.example.invalid", values["HTTPProxy"].Text);
        Assert.Equal(3128, values["HTTPPort"].Number);
        Assert.Empty(values["ExceptionsList"].Strings!);
        Assert.Equal(1, values["__INACTIVE__"].Number);
        Assert.Equal(new byte[] { 1, 2, 3 }, values["Other"].PropertyList);
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch;
    }

    private sealed class Backend : ISystemProxyBackend
    {
        public Dictionary<ProxyService, ProxySettings?> Services { get; } = [];
        public List<ProxyService> Writes { get; } = [];
        public List<ProxyService> ReadBack { get; } = [];
        public ProxyService[]? Visible { get; set; }
        public ProxyService? FailWrite { get; set; }
        public Action<ProxyService>? BeforeWrite { get; set; }
        public Action? AfterCommit { get; set; }
        public int Commits { get; private set; }
        public bool Locked { get; private set; }

        public void Lock()
        {
            Assert.False(Locked);
            Locked = true;
        }

        public void Unlock()
        {
            Assert.True(Locked);
            Locked = false;
        }

        public IReadOnlyList<ProxyService> ListServices() => Visible ?? Services.Keys.ToArray();

        public ProxySettings? ReadProxySettings(ProxyService service)
        {
            Assert.True(Locked);
            if (Commits > 0)
            {
                ReadBack.Add(service);
            }

            return Services[service];
        }

        public void WriteProxySettings(ProxyService service, ProxySettings? settings)
        {
            Assert.True(Locked);
            BeforeWrite?.Invoke(service);
            if (service == FailWrite)
            {
                throw new IOException("Service unavailable");
            }

            Writes.Add(service);
            Services[service] = settings is null ? null : new ProxySettings(new(settings.Values));
        }

        public void CommitAndApply()
        {
            Assert.True(Locked);
            Commits++;
            AfterCommit?.Invoke();
        }
    }
}
