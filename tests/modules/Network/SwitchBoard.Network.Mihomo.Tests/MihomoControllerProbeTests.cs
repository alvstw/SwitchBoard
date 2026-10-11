using System.Net;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Mihomo.Tests;

/// <summary>
/// SwitchBoard checks, instead of assuming, whether anything besides itself can reach the engine's controller.
/// </summary>
public sealed class MihomoControllerProbeTests
{
    private const string Socket = "unix:/Library/Application Support/SwitchBoard/run/engine/mihomo.sock";
    private const string Tcp = "http://127.0.0.1:9090";

    private static StubHandler Answers(HttpStatusCode status) => StubHandler.Json(status, """{"version":"1.19.31"}""");

    private static StubHandler NothingListens() => StubHandler.Throws(new HttpRequestException("Connection refused"));

    [Fact]
    public async Task Over_the_socket_with_no_tcp_controller_answering_the_controller_is_exclusively_switchboards()
    {
        var handler = NothingListens();

        var status = await handler.CreateProbe(Socket, Tcp).ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerTransport.UnixSocket, status.Transport);
        Assert.Equal(ControllerExposure.Closed, status.Exposure);
        Assert.True(status.IsExclusive);
        Assert.Equal("http://127.0.0.1:9090/version", Assert.Single(handler.Requests).Target);
    }

    [Fact]
    public async Task A_tcp_controller_that_answers_without_a_secret_is_open_to_every_local_process()
    {
        var status = await Answers(HttpStatusCode.OK).CreateProbe(Tcp).ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerTransport.LoopbackTcp, status.Transport);
        Assert.Equal(ControllerExposure.Open, status.Exposure);
        Assert.False(status.IsExclusive);
    }

    [Fact]
    public async Task A_tcp_controller_that_demands_a_secret_is_reported_as_protected_not_closed()
    {
        var status = await Answers(HttpStatusCode.Unauthorized).CreateProbe(Tcp).ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerExposure.SecretProtected, status.Exposure);
        Assert.False(status.IsExclusive);
    }

    [Fact]
    public async Task A_socket_installation_still_notices_a_tcp_controller_that_should_not_be_there()
    {
        var status = await Answers(HttpStatusCode.OK).CreateProbe(Socket, Tcp).ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerTransport.UnixSocket, status.Transport);
        Assert.Equal(ControllerExposure.Open, status.Exposure);
        Assert.False(status.IsExclusive);
    }

    [Fact]
    public async Task The_worst_answer_among_the_watched_addresses_wins()
    {
        var handler = new StubHandler(request => new HttpResponseMessage(
            request.RequestUri!.Port == 9091 ? HttpStatusCode.OK : HttpStatusCode.Unauthorized));

        var status = await handler.CreateProbe(Socket, Tcp, "http://127.0.0.1:9091", "http://127.0.0.1:9092").ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerExposure.Open, status.Exposure);
        Assert.Equal(3, handler.Requests.Count);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task Something_else_listening_on_a_watched_port_is_not_mistaken_for_a_controller(HttpStatusCode status)
    {
        var exposure = (await Answers(status).CreateProbe(Socket, Tcp).ProbeAsync(CancellationToken.None)).Exposure;

        Assert.Equal(ControllerExposure.Closed, exposure);
    }

    [Fact]
    public async Task Over_tcp_an_engine_that_does_not_answer_leaves_the_exposure_unknown()
    {
        var status = await NothingListens().CreateProbe(Tcp).ProbeAsync(CancellationToken.None);

        Assert.Equal(ControllerTransport.LoopbackTcp, status.Transport);
        Assert.Equal(ControllerExposure.Unknown, status.Exposure);
    }

    // SECURITY INVARIANT: the probe asks as an uninvited local process would. It never presents a secret.
    [Fact]
    public async Task The_probe_never_presents_a_credential()
    {
        var handler = Answers(HttpStatusCode.OK);

        await handler.CreateProbe(Tcp, "http://127.0.0.1:9091").ProbeAsync(CancellationToken.None);

        Assert.Equal(2, handler.Requests.Count);
        Assert.All(handler.Authorizations, authorization => Assert.Null(authorization));
        Assert.All(handler.Requests, request => Assert.EndsWith("/version", request.Target, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_probe_that_times_out_counts_as_nothing_listening_but_a_cancelled_caller_is_cancelled()
    {
        var timedOut = StubHandler.Throws(new TaskCanceledException("timeout")).CreateProbe(Socket, Tcp);
        Assert.Equal(ControllerExposure.Closed, (await timedOut.ProbeAsync(CancellationToken.None)).Exposure);

        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        var cancelled = StubHandler.Throws(new TaskCanceledException("cancelled")).CreateProbe(Socket, Tcp);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled.ProbeAsync(cancellation.Token));
    }
}
