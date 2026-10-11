using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Tests;

/// <summary>
/// One name looked up through the system resolver. The resolver here is always a test's own: nothing in these
/// tests is looked up for real, and every name and address is made up.
/// </summary>
public sealed class EngineDnsProbeTests
{
    private const string Name = "resolver-check.example.test";

    private static readonly IPAddress[] AnAddress = [IPAddress.Parse("198.18.0.12")];

    /// <summary>A resolver that records what it was asked and answers what the test scripted.</summary>
    private sealed class Resolver(Func<string, CancellationToken, Task<IPAddress[]>> answer)
    {
        public List<string> Asked { get; } = [];

        public static Resolver Answering(params IPAddress[] addresses) => new((_, _) => Task.FromResult(addresses));

        public static Resolver Failing(SocketError error) => new((_, _) => Task.FromException<IPAddress[]>(new SocketException((int)error)));

        /// <summary>Never answers, and lets go of the lookup when it is told to.</summary>
        public static Resolver Silent() => new(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return [];
        });

        /// <summary>Never answers, and cannot be told to let go, as a lookup that is under way cannot.</summary>
        public static Resolver Stuck() => new((_, _) => new TaskCompletionSource<IPAddress[]>().Task);

        public Task<IPAddress[]> ResolveAsync(string name, CancellationToken cancellationToken)
        {
            Asked.Add(name);
            return answer(name, cancellationToken);
        }
    }

    private static EngineDnsProbe Probe(StubEngineFacts engine, Resolver resolver, string? name = Name) =>
        Probe(engine, resolver, _ => true, name);

    private static EngineDnsProbe Probe(StubEngineFacts engine, Resolver resolver, Func<string, bool> holdsTheTraffic, string? name = Name) =>
        new(engine, Options.Create(new MonitorOptions { ResolvedName = name, PageDeadlineSeconds = MonitorOptions.LowestDeadlineSeconds }), holdsTheTraffic, resolver.ResolveAsync);

    [Fact]
    public async Task A_name_that_resolves_to_an_address_is_a_yes()
    {
        var resolver = Resolver.Answering(AnAddress);
        var probe = Probe(StubEngineFacts.TunnelOn, resolver);

        Assert.Equal(ProbeKind.EngineDns, probe.Kind);
        Assert.Equal(ProbeReply.Yes, await probe.AskAsync(CancellationToken.None));

        Assert.Equal([Name], resolver.Asked);
    }

    [Theory]
    [InlineData(SocketError.HostNotFound)]
    [InlineData(SocketError.TryAgain)]
    [InlineData(SocketError.NoData)]
    public async Task A_lookup_that_fails_is_a_no(SocketError error)
    {
        var probe = Probe(StubEngineFacts.TunnelOn, Resolver.Failing(error));

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));
    }

    [Fact]
    public async Task A_lookup_that_comes_back_with_no_address_is_a_no()
    {
        var probe = Probe(StubEngineFacts.TunnelOn, Resolver.Answering());

        Assert.Equal(ProbeReply.No, await probe.AskAsync(CancellationToken.None));
    }

    [Fact]
    public async Task An_engine_that_could_not_be_asked_leaves_the_question_unasked()
    {
        var resolver = Resolver.Answering(AnAddress);
        var probe = Probe(StubEngineFacts.Silent, resolver);

        Assert.Equal(ProbeReply.CouldNotAsk, await probe.AskAsync(CancellationToken.None));

        Assert.Empty(resolver.Asked);
    }

    // SECURITY INVARIANT: the name is looked up only while this Mac routes public traffic into the engine's
    // tunnel. With the tunnel gone the system resolver asks whatever the network outside names, from the
    // machine's real address, and its answer would be taken for the engine's.
    [Fact]
    public async Task While_the_tunnel_does_not_hold_the_traffic_nothing_is_looked_up_and_the_question_is_left_unasked()
    {
        var resolver = Resolver.Answering(AnAddress);
        var asked = new List<string>();
        var gone = Probe(StubEngineFacts.TunnelOn, resolver, device =>
        {
            asked.Add(device);
            return false;
        });
        var unnamed = Probe(StubEngineFacts.TunnelUnnamed, resolver, _ => true);

        Assert.Equal(ProbeReply.CouldNotAsk, await gone.AskAsync(CancellationToken.None));
        Assert.Equal(ProbeReply.CouldNotAsk, await unnamed.AskAsync(CancellationToken.None));

        Assert.Equal([StubEngineFacts.Tunnel], asked);
        Assert.Empty(resolver.Asked);
    }

    // Without the tunnel the system resolver is not the engine's. Its answer would say nothing of the engine,
    // and a yes from it would be counted as the engine's.
    [Fact]
    public async Task With_the_tunnel_off_the_question_does_not_apply_and_nothing_is_looked_up()
    {
        var resolver = Resolver.Answering(AnAddress);
        var probe = Probe(StubEngineFacts.NothingOn, resolver);

        Assert.Equal(ProbeReply.DoesNotApply, await probe.AskAsync(CancellationToken.None));

        Assert.Empty(resolver.Asked);
    }

    public static TheoryData<string?, string[], string?> Names => new()
    {
        // The name that is set is the one looked up, whatever the pages are.
        { "set.example.test", [], "set.example.test" },
        { "set.example.test", ["https://first.example.test/generate_204"], "set.example.test" },

        // With none set, it is the host of the first page, and of no other.
        { null, ["https://first.example.test/generate_204", "https://second.example.test/generate_204"], "first.example.test" },
        { "", ["http://first.example.test:8080/generate_204"], "first.example.test" },
        { "  ", ["https://first.example.test/generate_204"], "first.example.test" },
        { null, [], "www.gstatic.com" },

        // An address is not a name: it comes back as itself, from no resolver.
        { "192.0.2.7", [], null },
        { "2001:db8::7", [], null },
        { null, ["http://192.0.2.7/generate_204", "https://second.example.test/generate_204"], null },
        { null, ["https://[2001:db8::7]/generate_204"], null },

        // And what is not a name is not turned into one.
        { "two words", [], null },
        { null, ["not an address", "https://second.example.test/generate_204"], null },
    };

    [Theory]
    [MemberData(nameof(Names))]
    public void The_name_looked_up_is_the_one_that_is_set_or_else_the_first_pages(string? set, string[] pages, string? expected)
    {
        var watch = new MonitorOptions { ResolvedName = set };
        foreach (var page in pages)
        {
            watch.Pages.Add(page);
        }

        Assert.Equal(expected, EngineDnsProbe.NameToLookUp(watch));
    }

    // An address handed to a resolver comes back at once, and would be a yes for as long as it was asked,
    // with the engine's resolver answering or not.
    [Fact]
    public async Task With_no_name_to_look_up_the_question_does_not_apply_and_nothing_is_looked_up()
    {
        var resolver = Resolver.Answering(AnAddress);
        var probe = Probe(StubEngineFacts.TunnelOn, resolver, name: "192.0.2.7");

        Assert.Equal(ProbeReply.DoesNotApply, await probe.AskAsync(CancellationToken.None));

        Assert.Empty(resolver.Asked);
    }

    // The deadline is the probe's to keep. It holds whether the resolver lets go of the lookup or cannot.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_lookup_that_does_not_come_back_within_the_deadline_is_a_no(bool resolverLetsGo)
    {
        var probe = Probe(StubEngineFacts.TunnelOn, resolverLetsGo ? Resolver.Silent() : Resolver.Stuck());
        var asked = Stopwatch.StartNew();

        var reply = await probe.AskAsync(CancellationToken.None);

        Assert.Equal(ProbeReply.No, reply);
        Assert.InRange(asked.Elapsed, Watching.Deadline * 0.9, Watching.Deadline * 10);
    }

    // A deadline that passes is the probe's own answer. A caller that gives up is not told no: it asked for
    // nothing more, and a no it never waited for would be counted as evidence.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_caller_that_cancels_is_cancelled_and_not_told_no(bool resolverLetsGo)
    {
        var probe = Probe(StubEngineFacts.TunnelOn, resolverLetsGo ? Resolver.Silent() : Resolver.Stuck());
        using var whileWaiting = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        using var beforehand = new CancellationTokenSource();
        await beforehand.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(whileWaiting.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.AskAsync(beforehand.Token));
    }
}
