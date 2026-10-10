using CSharpFunctionalExtensions;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Engine.Mihomo;

internal sealed class MihomoEngineGateway(MihomoApiClient api, MihomoControllerProbe probe) : IEngineGateway
{
    public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) =>
        api.GetVersionAsync(cancellationToken)
            .Bind(version => api.GetConfigAsync(cancellationToken).Map(config => (Version: version, Config: config)))
            .Map(async read => MihomoTranslator.ToEngineStatus(read.Version, read.Config, await probe.ProbeAsync(cancellationToken)));
}
