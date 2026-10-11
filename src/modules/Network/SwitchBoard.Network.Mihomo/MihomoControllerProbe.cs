using System.Net;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Mihomo;

/// <summary>
/// Finds out whether the engine's controller can be reached by anything other than SwitchBoard. It asks each
/// watched loopback address for the engine's version without presenting any credential, exactly as an arbitrary
/// local process could.
/// </summary>
// SECURITY INVARIANT: the probe is how SwitchBoard checks, instead of assuming, that it holds the only way to
// steer the engine. It sends no secret, so its answer is what an uninvited local process would get. It only ever
// asks for the version, and only of loopback addresses.
internal sealed class MihomoControllerProbe(HttpClient http, IOptions<MihomoOptions> options)
{
    public const string HttpClientName = "SwitchBoard.Network.Mihomo.ControllerProbe";

    public async Task<ControllerStatus> ProbeAsync(CancellationToken cancellationToken)
    {
        var configured = Parse(options.Value.Controller);
        var transport = configured is null
            ? ControllerTransport.Unknown
            : configured.UnixSocketPath is null ? ControllerTransport.LoopbackTcp : ControllerTransport.UnixSocket;

        var addresses = new HashSet<Uri>();
        if (transport == ControllerTransport.LoopbackTcp)
        {
            addresses.Add(configured!.BaseAddress);
        }

        foreach (var watched in options.Value.WatchedTcpControllers)
        {
            if (Parse(watched) is { UnixSocketPath: null } address)
            {
                addresses.Add(address.BaseAddress);
            }
        }

        var worst = ControllerExposure.Unknown;
        foreach (var address in addresses)
        {
            var found = await AskAsync(address, cancellationToken);
            worst = (ControllerExposure)Math.Max((int)worst, (int)found);
        }

        // Nothing answered on TCP. Over the Unix socket that means the controller is closed to everyone else;
        // over TCP it means the engine itself did not answer, so nothing is known.
        if (worst == ControllerExposure.Unknown && transport == ControllerTransport.UnixSocket)
        {
            worst = ControllerExposure.Closed;
        }

        return new ControllerStatus(transport, worst);
    }

    private async Task<ControllerExposure> AskAsync(Uri address, CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(address, "version"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return response.StatusCode switch
            {
                HttpStatusCode.OK => ControllerExposure.Open,
                HttpStatusCode.Unauthorized => ControllerExposure.SecretProtected,

                // Something else is listening there; it is not an engine controller.
                _ => ControllerExposure.Unknown,
            };
        }
        catch (HttpRequestException)
        {
            return ControllerExposure.Unknown;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return ControllerExposure.Unknown;
        }
    }

    private static MihomoControllerAddress? Parse(string value) =>
        MihomoControllerAddress.TryParse(value, out var address, out _) ? address : null;
}
