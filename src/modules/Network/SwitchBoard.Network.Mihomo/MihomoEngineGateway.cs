using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Mihomo;

internal sealed class MihomoEngineGateway(MihomoApiClient api, MihomoControllerProbe probe) : IEngineGateway
{
    public Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken) =>
        api.GetVersionAsync(cancellationToken)
            .Bind(version => api.GetConfigAsync(cancellationToken).Map(config => (Version: version, Config: config)))
            .Map(async read => MihomoTranslator.ToEngineStatus(read.Version, read.Config, await probe.ProbeAsync(cancellationToken)));

    public async Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken)
    {
        // Four reads that do not depend on each other, asked together. The engine has no call that answers
        // them as one, so this is as near to one moment as its controller allows, and the whole reading takes
        // no longer than the slowest of them, which the client's own deadline bounds.
        var version = api.GetVersionAsync(cancellationToken);
        var settings = api.ReadConfigAsync(cancellationToken);
        var rules = api.ReadRulesAsync(cancellationToken);
        var proxies = api.ReadProxiesAsync(cancellationToken);
        await Task.WhenAll(version, settings, rules, proxies);

        // SECURITY INVARIANT: an engine that did not answer one of them is an engine that is unavailable. The
        // audit is never made from part of a reading, which would say "in order" of what was not looked at.
        if (!(await version).TryGetValue(out var named, out var error)
            || !(await settings).TryGetValue(out var inForce, out error)
            || !(await rules).TryGetValue(out var listedRules, out error)
            || !(await proxies).TryGetValue(out var listedProxies, out error))
        {
            return error;
        }

        // An answer that came and is not JSON is found out here, where it is read, and is the same as one that
        // did not come.
        return MihomoTranslator.ToRunningEngine(named, inForce, listedRules, listedProxies);
    }
}
