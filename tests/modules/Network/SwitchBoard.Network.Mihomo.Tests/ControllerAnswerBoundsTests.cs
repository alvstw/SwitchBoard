using System.Diagnostics;
using CSharpFunctionalExtensions;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Network.Internal.Routing;
using static SwitchBoard.Network.Mihomo.Tests.EngineAnswers;
using Answer = SwitchBoard.Network.Mihomo.Tests.StandInController.Answer;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// The bounds on what the controller may answer: how large, and how long it may take. They are held on the
/// adapter as a host registers it, with its real client and its real handler, against a controller on a socket
/// of the test's own. A stand-in for the client would have bounds of its own, or none.
/// </summary>
public sealed class ControllerAnswerBoundsTests
{
    private const string TooLarge = "The engine's controller answered with more than SwitchBoard reads.";

    private static Answer Ordinary(string path) => path switch
    {
        "/version" => new Answer(EngineAnswers.Version),
        "/configs" => new Answer(Configs),
        "/rules" => new Answer(Rules),
        "/proxies" => new Answer(Proxies),
        _ => new Answer(string.Empty, Status: "404 Not Found"),
    };

    private static StandInController Controller(string path, Func<Answer, Answer> change) =>
        new(asked => asked == path ? change(Ordinary(asked)) : Ordinary(asked));

    // SECURITY INVARIANT: every answer of the controller's is bounded in size and in time on the one client that
    // reaches it. This is the registered client, the one a host uses: a client a test made would say nothing of it.
    [Theory]
    [InlineData(5)]
    [InlineData(1)]
    [InlineData(60)]
    public async Task The_registered_client_bounds_every_answer_in_size_and_in_time(int timeoutSeconds)
    {
        await using var controller = new StandInController(Ordinary);
        await using var provider = controller.Compose(timeoutSeconds);

        var client = provider.GetRequiredService<MihomoControllerClient>().Http;

        Assert.Equal(16 * 1024 * 1024, MihomoControllerClient.MaxResponseBytes);
        Assert.Equal(MihomoControllerClient.MaxResponseBytes, client.MaxResponseContentBufferSize);
        Assert.Equal(TimeSpan.FromSeconds(timeoutSeconds), client.Timeout);
        Assert.Same(client, provider.GetRequiredService<MihomoControllerClient>().Http);
    }

    // The sizes are named, each chosen from what the engine can answer on that path, and this is where they are held.
    [Fact]
    public void An_answer_that_is_a_line_or_a_page_is_read_against_a_much_smaller_size_than_a_list()
    {
        Assert.Equal(4 * 1024, MihomoApiClient.MaxVersionBytes);
        Assert.Equal(1024 * 1024, MihomoApiClient.MaxSettingsBytes);
        Assert.Equal(16 * 1024 * 1024, MihomoApiClient.MaxListBytes);
        Assert.True(MihomoApiClient.MaxSettingsBytes * 16 <= MihomoApiClient.MaxListBytes);
        Assert.True(MihomoApiClient.MaxVersionBytes * 256 <= MihomoApiClient.MaxSettingsBytes);
        Assert.True(MihomoApiClient.MaxListBytes <= MihomoControllerClient.MaxResponseBytes);

        // What the engine answers at v1.19.31 fits many times over: the bounds refuse no engine that is in order.
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(EngineAnswers.Version) * 50 < MihomoApiClient.MaxVersionBytes);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(Configs) * 100 < MihomoApiClient.MaxSettingsBytes);
    }

    public static TheoryData<string, int, bool> EveryReadOfTheAuditAndItsSize => new()
    {
        { "/version", MihomoApiClient.MaxVersionBytes, true },
        { "/version", MihomoApiClient.MaxVersionBytes, false },
        { "/configs", MihomoApiClient.MaxSettingsBytes, true },
        { "/configs", MihomoApiClient.MaxSettingsBytes, false },
        { "/rules", MihomoApiClient.MaxListBytes, true },
        { "/rules", MihomoApiClient.MaxListBytes, false },
        { "/proxies", MihomoApiClient.MaxListBytes, true },
        { "/proxies", MihomoApiClient.MaxListBytes, false },
    };

    // SECURITY INVARIANT: an answer of exactly its size is read, and one byte more is an engine that is
    // unavailable, whether the controller says how long its answer is or sends it without saying. Through the
    // real client and the real handler, as the audit is made.
    [Theory]
    [MemberData(nameof(EveryReadOfTheAuditAndItsSize))]
    public async Task One_byte_more_than_an_answer_may_have_is_an_engine_that_is_unavailable(string path, int most, bool declared)
    {
        await using var atItsSize = Controller(path, answer => answer with { Length = most, Declared = declared });
        await using var oneMore = Controller(path, answer => answer with { Length = most + 1L, Declared = declared });
        await using var within = atItsSize.Compose();
        await using var beyond = oneMore.Compose();
        await using var withinScope = within.CreateAsyncScope();
        await using var beyondScope = beyond.CreateAsyncScope();

        var read = await withinScope.ServiceProvider.GetRequiredService<IEngineGateway>().ReadRunningAsync(CancellationToken.None);
        var refused = await beyondScope.ServiceProvider.GetRequiredService<IEngineGateway>().ReadRunningAsync(CancellationToken.None);

        Assert.True(read.IsSuccess, $"An answer of exactly {most} bytes was refused: {(read.IsFailure ? read.Error.Message : null)}");
        Assert.Equal("v1.19.31", read.Value.Version);
        Assert.Equal(new EngineUnavailableError(TooLarge), refused.Error);
    }

    // The status and the list of groups read the same paths, and are held to the same sizes.
    [Fact]
    public async Task The_status_and_the_groups_are_held_to_the_same_sizes()
    {
        await using var largeVersion = Controller("/version", answer => answer with { Length = MihomoApiClient.MaxVersionBytes + 1L });
        await using var largeSettings = Controller("/configs", answer => answer with { Length = MihomoApiClient.MaxSettingsBytes + 1L, Declared = false });
        await using var largeProxies = Controller("/proxies", answer => answer with { Length = MihomoApiClient.MaxListBytes + 1L, Declared = false });

        async Task<Error> StatusAsync(StandInController controller)
        {
            await using var provider = controller.Compose();
            await using var scope = provider.CreateAsyncScope();
            return (await scope.ServiceProvider.GetRequiredService<IEngineGateway>().GetStatusAsync(CancellationToken.None)).Error;
        }

        Assert.Equal(new EngineUnavailableError(TooLarge), await StatusAsync(largeVersion));
        Assert.Equal(new EngineUnavailableError(TooLarge), await StatusAsync(largeSettings));

        await using var provider = largeProxies.Compose();
        await using var scope = provider.CreateAsyncScope();
        Assert.Equal(new EngineUnavailableError(TooLarge), (await scope.ServiceProvider.GetRequiredService<IProxyGroupRepository>().GetListAsync(CancellationToken.None)).Error);
    }

    // SECURITY INVARIANT: a call that reads nothing of an answer is bounded too, by the client itself. Without
    // the client's own bound, a controller could have the daemon take in whatever it sends after a selection.
    [Fact]
    public async Task An_answer_to_a_selection_that_is_larger_than_the_client_takes_is_an_engine_that_is_unavailable()
    {
        await using var controller = new StandInController(_ => new Answer("{}", Length: MihomoControllerClient.MaxResponseBytes + 1));
        await using var provider = controller.Compose();
        await using var scope = provider.CreateAsyncScope();
        var change = new SelectionChange(ProxyName.Create("Exit").Value, null, ProxyName.Create("tokyo").Value);

        var applied = await scope.ServiceProvider.GetRequiredService<IProxyGroupRepository>().ApplyAsync(change, CancellationToken.None);
        var tested = await new MihomoApiClient(provider.GetRequiredService<MihomoControllerClient>().Http)
            .TestDelayAsync("tokyo", new Uri("https://probe.example.test/generate_204"), TimeSpan.FromSeconds(1), CancellationToken.None);

        Assert.IsType<EngineUnavailableError>(applied.Error);
        Assert.IsType<EngineUnavailableError>(tested.Error);
    }

    // SECURITY INVARIANT: an answer has the client's time to be whole, its last byte included. A controller that
    // sends its headers and then stops does not hold a reading, or an audit, any longer than that.
    [Theory]
    [InlineData("/version", true)]
    [InlineData("/configs", false)]
    [InlineData("/rules", true)]
    [InlineData("/rules", false)]
    [InlineData("/proxies", true)]
    public async Task An_answer_that_begins_and_does_not_end_in_time_is_an_engine_that_is_unavailable(string path, bool declared)
    {
        // Well within what any of the answers may have, so that it is the time that runs out and not the size.
        await using var controller = Controller(path, answer => answer with { Length = 2048, Declared = declared, StopsAfter = 10 });
        await using var provider = controller.Compose(timeoutSeconds: 1);
        await using var scope = provider.CreateAsyncScope();

        var watch = Stopwatch.StartNew();
        var read = await scope.ServiceProvider.GetRequiredService<IEngineGateway>().ReadRunningAsync(CancellationToken.None);

        Assert.Equal(new EngineUnavailableError("The engine's controller did not answer in time."), read.Error);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"The reading waited {watch.Elapsed} for an answer that did not end.");
    }

    [Fact]
    public async Task A_caller_that_gives_up_while_an_answer_is_coming_is_cancelled_and_not_told_the_engine_is_unavailable()
    {
        await using var controller = Controller("/rules", answer => answer with { Length = 64 * 1024, StopsAfter = 10 });
        await using var provider = controller.Compose(timeoutSeconds: 30);
        await using var scope = provider.CreateAsyncScope();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scope.ServiceProvider.GetRequiredService<IEngineGateway>().ReadRunningAsync(cancellation.Token));
    }

    // An answer that is broken off before it is whole is an engine that is unavailable, and never part of a reading.
    [Fact]
    public async Task An_answer_that_is_broken_off_is_an_engine_that_is_unavailable()
    {
        await using var controller = new StandInController(asked => asked == "/proxies" ? new Answer(Proxies[..200]) : Ordinary(asked));
        await using var provider = controller.Compose();
        await using var scope = provider.CreateAsyncScope();

        var read = await scope.ServiceProvider.GetRequiredService<IEngineGateway>().ReadRunningAsync(CancellationToken.None);

        Assert.Equal(new EngineUnavailableError(MihomoApiClient.CouldNotBeRead), read.Error);
    }
}
