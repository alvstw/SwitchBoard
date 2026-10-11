using System.Net;
using System.Text;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using static SwitchBoard.Network.Mihomo.Tests.EngineAnswers;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>Kept apart from every other test: it counts what one thread allocates, and looks at how large the heap gets.</summary>
[CollectionDefinition(nameof(AuditCost), DisableParallelization = true)]
public sealed class AuditCost;

/// <summary>
/// What one leak audit costs when the engine's answers are as large as they may be: what is allocated to read
/// the four answers and make the audit of them, each answer at its size or its count. The budget is a named
/// value and is held here; what was measured is in the record, and is measured again by running these with
/// <c>SWITCHBOARD_AUDIT_COST</c> naming a file to write to.
/// </summary>
[Collection(nameof(AuditCost))]
public sealed class AuditCostTests
{
    private const int MiB = 1024 * 1024;

    /// <summary>
    /// What one audit may allocate at the caps, whatever the answers hold: the answers themselves, which come to
    /// some thirty megabytes, and what is made of a hundred thousand rules or of four million members. Measured
    /// at 80 to 97 MiB; this leaves a third above that.
    /// </summary>
    private const long MayAllocate = 128L * MiB;

    /// <summary>
    /// What reading answers may allocate when they hold nothing SwitchBoard reads: the room they are read into,
    /// which is their own size, 33 MiB at the caps, and nothing for what is passed over.
    /// </summary>
    private const long MayAllocateForNothingRead = 40L * MiB;

    private static byte[] Utf8(StringBuilder json) => Encoding.UTF8.GetBytes(json.ToString());

    /// <summary>Rules as v1.19.31 writes them, each with what it says of being switched off, up to a size.</summary>
    private static byte[] RulesAsTheEngineWritesThem(int upToBytes)
    {
        var json = new StringBuilder(upToBytes + 512).Append("{\"rules\":[");
        for (var index = 0; json.Length < upToBytes - 600; index++)
        {
            json.Append(index == 0 ? string.Empty : ",")
                .Append("{\"index\":").Append(index).Append(",\"type\":\"DomainSuffix\",\"payload\":\"host-").Append(index)
                .Append(".corp.example\",\"proxy\":\"").Append(index % 3 == 0 ? "Work" : index % 3 == 1 ? "Exit" : "DIRECT")
                .Append("\",\"size\":-1,\"extra\":{\"disabled\":false,\"hitCount\":12,\"hitAt\":\"2026-10-11T08:00:00.123456+08:00\",\"missCount\":340,\"missAt\":\"2026-10-11T08:01:00.5+08:00\"}}");
        }

        return Utf8(json.Append(",{\"index\":0,\"type\":\"Match\",\"payload\":\"\",\"proxy\":\"Exit\",\"size\":-1,\"extra\":{\"disabled\":false,\"hitCount\":0,\"hitAt\":\"1970-01-01T08:00:00+08:00\",\"missCount\":0,\"missAt\":\"1970-01-01T08:00:00+08:00\"}}]}"));
    }

    /// <summary>As many rules as are read, each as short as a rule can be.</summary>
    private static byte[] AsManyRulesAsAreRead()
    {
        var json = new StringBuilder(8 * MiB).Append("{\"rules\":[");
        for (var index = 0; index < MihomoTranslator.MaxRules - 1; index++)
        {
            json.Append("{\"type\":\"Domain\",\"payload\":\"host-").Append(index).Append(".example\",\"proxy\":\"Exit\",\"extra\":{\"disabled\":false}},");
        }

        return Utf8(json.Append("{\"type\":\"Match\",\"payload\":\"\",\"proxy\":\"Exit\",\"extra\":{\"disabled\":false}}]}"));
    }

    /// <summary>Proxies as v1.19.31 writes them, each with the history of its delays, and groups that list them all, up to a size.</summary>
    private static byte[] ProxiesAsTheEngineWritesThem(int exits, int groups)
    {
        var json = new StringBuilder(16 * MiB).Append("{\"proxies\":{")
            .Append("\"DIRECT\":{\"alive\":true,\"extra\":{},\"history\":[],\"name\":\"DIRECT\",\"type\":\"Direct\",\"udp\":true,\"uot\":false,\"xudp\":false},")
            .Append("\"REJECT\":{\"alive\":true,\"extra\":{},\"history\":[],\"name\":\"REJECT\",\"type\":\"Reject\",\"udp\":true,\"uot\":false,\"xudp\":false}");
        const string history = "{\"time\":\"2026-10-11T08:00:00.1+08:00\",\"delay\":42}";
        var histories = string.Join(',', Enumerable.Repeat(history, 10));
        for (var index = 0; index < exits; index++)
        {
            json.Append(",\"exit-").Append(index).Append("\":{\"alive\":true,\"dialer-proxy\":\"\",\"extra\":{\"https://probe.example.test/generate_204\":{\"alive\":true,\"history\":[")
                .Append(histories).Append("]}},\"history\":[").Append(histories)
                .Append("],\"id\":\"0b0d1f6e-0001-4000-8000-000000000009\",\"interface\":\"\",\"mptcp\":false,\"name\":\"exit-").Append(index)
                .Append("\",\"provider-name\":\"made-up\",\"routing-mark\":0,\"smux\":false,\"tfo\":false,\"type\":\"Shadowsocks\",\"udp\":true,\"uot\":false,\"xudp\":false}");
        }

        foreach (var group in Enumerable.Range(0, groups).Select(index => $"Group-{index}").Append("Exit").Append("Work").Append("GLOBAL"))
        {
            json.Append(",\"").Append(group).Append("\":{\"alive\":true,\"all\":[\"DIRECT\"");
            for (var index = 0; index < exits; index++)
            {
                json.Append(",\"exit-").Append(index).Append('"');
            }

            json.Append("],\"emptyFallback\":\"COMPATIBLE\",\"extra\":{},\"hidden\":false,\"history\":[],\"icon\":\"\",\"name\":\"").Append(group)
                .Append("\",\"now\":\"exit-0\",\"testUrl\":\"\",\"type\":\"Selector\",\"udp\":true,\"uot\":false,\"xudp\":false}");
        }

        return Utf8(json.Append("}}"));
    }

    /// <summary>As many proxies as are read, and one group that lists every one of them.</summary>
    private static byte[] AsManyProxiesAsAreRead()
    {
        var json = new StringBuilder(2 * MiB).Append("{\"proxies\":{\"DIRECT\":{\"type\":\"Direct\",\"udp\":true}");
        var exits = MihomoTranslator.MaxProxies - 3;
        for (var index = 0; index < exits; index++)
        {
            json.Append(",\"exit-").Append(index).Append("\":{\"type\":\"WireGuard\",\"udp\":true}");
        }

        foreach (var group in new[] { "Exit", "GLOBAL" })
        {
            json.Append(",\"").Append(group).Append("\":{\"type\":\"Selector\",\"udp\":true,\"now\":\"exit-0\",\"all\":[\"DIRECT\"");
            for (var index = 0; index < exits; index++)
            {
                json.Append(",\"exit-").Append(index).Append('"');
            }

            json.Append("]}");
        }

        return Utf8(json.Append("}}"));
    }

    /// <summary>An answer of a size that is nothing but the smallest values JSON has, in a list under a name.</summary>
    private static byte[] NothingButEmptyLists(string name, int bytes)
    {
        var json = new StringBuilder(bytes + 16).Append("{\"").Append(name).Append("\":[");
        while (json.Length < bytes - 8)
        {
            json.Append("[],");
        }

        return Utf8(json.Append("[]]}"));
    }

    /// <summary>Groups that each list as many members as a group may, as short as a member can be, up to a size.</summary>
    private static byte[] NothingButMembers(int bytes)
    {
        var json = new StringBuilder(bytes + 64).Append("{\"proxies\":{\"a\":{\"type\":\"WireGuard\",\"udp\":true}");
        var members = string.Join(',', Enumerable.Repeat("\"a\"", MihomoTranslator.MaxProxies));
        for (var group = 0; json.Length + members.Length + 64 < bytes; group++)
        {
            json.Append(",\"g").Append(group).Append("\":{\"type\":\"Selector\",\"udp\":true,\"now\":\"a\",\"all\":[").Append(members).Append("]}");
        }

        return Utf8(json.Append("}}"));
    }

    /// <summary>
    /// An answer that does not say how long it is, which is how the engine sends whatever is longer than a couple
    /// of kilobytes. The adapter then cannot make room for it once, and makes room as it comes.
    /// </summary>
    private sealed class WithoutItsLength(byte[] body) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => stream.WriteAsync(body).AsTask();

        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new MemoryStream(body, writable: false));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private static MihomoEngineGateway Gateway(byte[] rules, byte[] proxies, byte[]? settings = null, bool sayingHowLong = true) => new StubHandler(request =>
    {
        var body = request.RequestUri!.AbsolutePath switch
        {
            "/version" => Encoding.UTF8.GetBytes(EngineAnswers.Version),
            "/configs" => settings ?? Encoding.UTF8.GetBytes(Configs),
            "/rules" => rules,
            "/proxies" => proxies,
            var other => throw new Xunit.Sdk.XunitException($"The adapter asked for {other}."),
        };
        HttpContent content = sayingHowLong ? new ByteArrayContent(body) : new WithoutItsLength(body);
        content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
        Assert.Equal(sayingHowLong, content.Headers.ContentLength is not null);
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
    }).CreateGateway();

    /// <summary>One audit, read and made, with what the thread that made it allocated and how far the heap rose while it did.</summary>
    private static async Task<(LeakAudit? Audit, long Allocated, long HeapRose, TimeSpan Took)> MeasureAsync(MihomoEngineGateway gateway)
    {
        // Once before, on the same answers, so that what is measured is the audit and not the first use of the code.
        _ = await gateway.ReadRunningAsync(CancellationToken.None);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        var before = GC.GetTotalMemory(forceFullCollection: true);
        var highest = before;
        using var stop = new CancellationTokenSource();
        var watching = Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                highest = Math.Max(highest, GC.GetTotalMemory(forceFullCollection: false));
                Thread.Sleep(1);
            }
        });

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        var read = gateway.ReadRunningAsync(CancellationToken.None);
        Assert.True(read.IsCompleted, "The reading left the thread it was measured on.");
        var audit = read.Result.IsSuccess ? LeakRules.Audit(read.Result.Value, MachineIpv6.NoGlobalAddress) : null;
        var allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        var took = watch.Elapsed;

        await stop.CancelAsync();
        await watching;
        return (audit, allocated, highest - before, took);
    }

    private static void Record(string what, long answers, long allocated, long heapRose, TimeSpan took)
    {
        if (Environment.GetEnvironmentVariable("SWITCHBOARD_AUDIT_COST") is { Length: > 0 } file)
        {
            File.AppendAllText(file, $"{what}: answers {answers / (double)MiB:0.0} MiB, allocated {allocated / (double)MiB:0.0} MiB, heap rose {heapRose / (double)MiB:0.0} MiB, took {took.TotalMilliseconds:0} ms\n");
        }
    }

    /// <summary>
    /// How long reading the answers and making the audit of them may take at the caps, on the machine the tests
    /// run on. It is many times what was measured, and is there to catch work that grows with every name or
    /// every rule, not to time the machine.
    /// </summary>
    private static readonly TimeSpan MayTake = TimeSpan.FromSeconds(10);

    // What an audit costs is held to a budget for answers as the engine writes them, at the size an answer may
    // have, sent as the engine sends them: without saying how long they are.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task One_audit_of_answers_as_large_as_they_may_be_stays_within_what_it_may_allocate(bool sayingHowLong)
    {
        var rules = RulesAsTheEngineWritesThem(MihomoApiClient.MaxListBytes);
        var proxies = ProxiesAsTheEngineWritesThem(exits: 6_000, groups: 60);
        Assert.InRange(rules.Length, MihomoApiClient.MaxListBytes - 1024, MihomoApiClient.MaxListBytes);
        Assert.InRange(proxies.Length, 12 * MiB, MihomoApiClient.MaxListBytes);

        var (audit, allocated, heapRose, took) = await MeasureAsync(Gateway(rules, proxies, sayingHowLong: sayingHowLong));

        Record($"answers as the engine writes them, at their size, {(sayingHowLong ? "saying" : "not saying")} how long they are", rules.Length + proxies.Length, allocated, heapRose, took);
        Assert.NotNull(audit);
        Assert.DoesNotContain(audit.CannotBeTold, notTold => notTold.Reason != LeakNotToldReason.OnlyInConfiguration);
        Assert.True(allocated <= MayAllocate, $"One audit allocated {allocated / MiB} MiB, and may allocate {MayAllocate / MiB} MiB.");
        Assert.True(took <= MayTake, $"One audit took {took}, and may take {MayTake}.");
    }

    // As many rules, proxies, and members as are read, each as short as it can be.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task One_audit_of_as_many_rules_proxies_and_members_as_are_read_stays_within_what_it_may_allocate(bool sayingHowLong)
    {
        var rules = AsManyRulesAsAreRead();
        var proxies = AsManyProxiesAsAreRead();

        var (audit, allocated, heapRose, took) = await MeasureAsync(Gateway(rules, proxies, sayingHowLong: sayingHowLong));

        Record($"as many rules, proxies, and members as are read, {(sayingHowLong ? "saying" : "not saying")} how long they are", rules.Length + proxies.Length, allocated, heapRose, took);
        Assert.NotNull(audit);
        Assert.DoesNotContain(audit.CannotBeTold, notTold => notTold.Reason != LeakNotToldReason.OnlyInConfiguration);
        Assert.True(allocated <= MayAllocate, $"One audit allocated {allocated / MiB} MiB, and may allocate {MayAllocate / MiB} MiB.");
        Assert.True(took <= MayTake, $"One audit took {took}, and may take {MayTake}.");
    }

    // SECURITY INVARIANT: what an answer costs to read does not grow with how many values it holds. An answer of
    // its full size that is nothing but the smallest values JSON has costs the room it was read into, and not
    // many times its size.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Answers_that_are_nothing_but_small_values_cost_no_more_than_the_room_they_are_read_into(bool sayingHowLong)
    {
        var rules = NothingButEmptyLists("rules", MihomoApiClient.MaxListBytes);
        var proxies = NothingButEmptyLists("proxies", MihomoApiClient.MaxListBytes);
        var settings = NothingButEmptyLists("tun", MihomoApiClient.MaxSettingsBytes);

        var (audit, allocated, heapRose, took) = await MeasureAsync(Gateway(rules, proxies, settings, sayingHowLong));

        Record($"answers that are nothing but empty lists, at their size, {(sayingHowLong ? "saying" : "not saying")} how long they are", rules.Length + proxies.Length + settings.Length, allocated, heapRose, took);
        Assert.NotNull(audit);
        Assert.Empty(audit.InOrder);
        Assert.True(allocated <= MayAllocateForNothingRead, $"Reading answers that hold nothing allocated {allocated / MiB} MiB, and may allocate {MayAllocateForNothingRead / MiB} MiB.");
        Assert.True(took <= MayTake, $"Reading them took {took}, and may take {MayTake}.");
    }

    // Groups that each list as many members as a group may: the names are met once, and each member costs a reference.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Proxies_that_are_nothing_but_members_stay_within_what_an_audit_may_allocate(bool sayingHowLong)
    {
        var proxies = NothingButMembers(MihomoApiClient.MaxListBytes);

        var (audit, allocated, heapRose, took) = await MeasureAsync(Gateway(Encoding.UTF8.GetBytes(Rules), proxies, sayingHowLong: sayingHowLong));

        Record($"proxies that are nothing but members, at their size, {(sayingHowLong ? "saying" : "not saying")} how long they are", proxies.Length, allocated, heapRose, took);
        Assert.NotNull(audit);
        Assert.True(allocated <= MayAllocate, $"One audit allocated {allocated / MiB} MiB, and may allocate {MayAllocate / MiB} MiB.");
        Assert.True(took <= MayTake, $"One audit took {took}, and may take {MayTake}.");
    }
}
