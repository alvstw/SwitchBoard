using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.Coordinator;

public sealed partial class RootSupervisorCoordinator
{
    private readonly Lock _guardLock = new();
    private readonly Lock _proxyLock = new();
    private readonly Lock _teardownLock = new();
    private long _unsealEpoch;
    private IGuardTunnelHandle? _tunnel;
    private ISessionDnsHandle? _dns;
    private string? _dnsTarget;
    private ITimer? _faultTimer;
    private long _faultGeneration;

    private bool Current(long epoch) => epoch == Interlocked.Read(ref _unsealEpoch) && !_shutdown.IsCancellationRequested;

    private bool StepGuard(GuardEvent evt)
    {
        var result = NetworkGuardFsm.Step(_guard, evt, Now());
        if (result.Accepted)
        {
            _guard = result.NextState;
        }

        return result.Accepted;
    }

    private UnitResult SetGuard(GuardSetConfigRequest request, long epoch)
    {
        if (request.DnsTargetIpv4 is { } target && (request.Mode != GuardMode.GuardTunnel || !ValidSyntheticDns(target)))
        {
            return new InvalidValueError("Expected a synthetic session DNS address.");
        }

        lock (_guardLock)
        {
            if (!Current(epoch) || !StepGuard(new ConfigureGuard(request.Mode, request.FaultPolicy,
                TimeSpan.FromSeconds(request.FaultReleaseTimeoutSeconds), request.BlockIpv6)))
            {
                return new ConflictError("Cannot change guard configuration.");
            }

            _dnsTarget = request.DnsTargetIpv4;
        }

        return EnsureGuard(epoch);
    }

    private static bool ValidSyntheticDns(string target)
    {
        var last = target.LastIndexOf('.');
        if (last <= 0 || !target.EndsWith(".2", StringComparison.Ordinal))
        {
            return false;
        }

        return SyntheticIpPool.Create(target[..last] + ".0/24").TryGetValue(out var pool) && pool.SessionDnsIpv4 == target;
    }

    private bool GuardReady(long epoch)
    {
        lock (_guardLock)
        {
            return Current(epoch) && _guard.Phase != GuardPhase.Unsealing && (_guard.ConfiguredMode == GuardMode.Off ||
                _guard.Phase is GuardPhase.GuardTunnelActive or GuardPhase.HoldingOnFault &&
                _tunnel is { IsDraining: true } && _guard.TunnelOpened &&
                (!_guard.ExpectsSessionDns || _dns is not null && _guard.DnsRegistered));
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL & INV-GUARD-ROUTES-DISJOINT
    // Native calls execute outside the state mutex. An obsolete opener owns and closes its own result.
    private UnitResult EnsureGuard(long epoch)
    {
        GuardState activation;
        string? target;
        lock (_guardLock)
        {
            if (GuardReady(epoch))
            {
                return UnitResult.Success();
            }

            if (!Current(epoch) || !StepGuard(new ActivateGuard(NextOperation(), _guard.BlockIpv6, _dnsTarget)))
            {
                return new ConflictError("Guard activation refused.");
            }

            activation = _guard;
            target = _dnsTarget;
        }

        var id = activation.OperationId;
        IGuardTunnelHandle? tunnel = null;
        ISessionDnsHandle? dns = null;
        try
        {
            var routes = GuardRoutePolicy.GuardIpv4Routes
                .Concat(activation.BlockIpv6 ? GuardRoutePolicy.GuardIpv6Routes : [])
                .Select(route => RoutePrefix.Create(route.Value).Value).ToArray();
            var opened = _runtime.OpenGuardTunnel(activation.BlockIpv6, routes, count => Dropped(id, count));
            if (!opened.TryGetValue(out tunnel) || !tunnel.IsDraining)
            {
                return new UnavailableError("Guard tunnel unavailable.");
            }

            lock (_guardLock)
            {
                if (!Current(epoch) || !StepGuard(new GuardTunnelOpened(id, tunnel.InterfaceName)))
                {
                    return new ConflictError("Obsolete guard activation.");
                }

                _tunnel = tunnel;
                tunnel = null;
            }

            if (target is not null)
            {
                if (!_runtime.OpenSessionDns(target).TryGetValue(out dns))
                {
                    return new UnavailableError("Session DNS unavailable.");
                }

                lock (_guardLock)
                {
                    if (!Current(epoch) || !StepGuard(new SessionDnsRegistered(id, dns.Key)))
                    {
                        return new ConflictError("Obsolete DNS activation.");
                    }

                    _dns = dns;
                    dns = null;
                }
            }

            return GuardReady(epoch) ? UnitResult.Success() : new UnavailableError("Guard not ready.");
        }
        finally
        {
            lock (_guardLock)
            {
                if (_guard.OperationId == id && !GuardReady(epoch) &&
                    StepGuard(new GuardActivationFailed(id, "Guard readiness failed.")))
                {
                    tunnel ??= _tunnel;
                    dns ??= _dns;
                    _tunnel = null;
                    _dns = null;
                }
            }

            Close(tunnel);
            Close(dns);
        }
    }

    private void Dropped(long id, long count)
    {
        lock (_guardLock)
        {
            if (_guard.OperationId == id)
            {
                StepGuard(new GuardPacketsDropped(count));
            }
        }
    }

    private void GuardFaulted()
    {
        lock (_guardLock)
        {
            if (StepGuard(new GuardEngineFaulted()) && _guard.FaultPolicy == GuardFaultPolicy.ReleaseAfterTimeout)
            {
                var generation = ++_faultGeneration;
                _faultTimer = _clock.CreateTimer(_ => Unseal(new GuardFaultTimeoutElapsed(), generation), null,
                    _guard.EffectiveFaultReleaseTimeout, Timeout.InfiniteTimeSpan);
            }
        }
    }

    private void GuardRecovered(long epoch)
    {
        lock (_guardLock)
        {
            if (_guard.Phase == GuardPhase.HoldingOnFault && GuardReady(epoch) &&
                StepGuard(new GuardEngineRecovered(_guard.OperationId)))
            {
                _faultGeneration++;
                _faultTimer?.Dispose();
                _faultTimer = null;
            }
        }
    }

    private static bool Close(IDisposable? handle)
    {
        try
        {
            handle?.Dispose();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Never take the operations semaphore. Detach handles and fence callbacks before any potentially blocking teardown.
    private UnitResult Unseal(GuardEvent evt, long? faultGeneration = null)
    {
        lock (_teardownLock)
        {
            IGuardTunnelHandle? tunnel;
            ISessionDnsHandle? dns;
            long id;
            lock (_guardLock)
            {
                if (faultGeneration is not null && _faultGeneration != faultGeneration || !StepGuard(evt))
                {
                    return new ConflictError("Obsolete teardown.");
                }

                Interlocked.Increment(ref _unsealEpoch);
                id = _guard.OperationId;
                _faultGeneration++;
                _faultTimer?.Dispose();
                _faultTimer = null;
                tunnel = _tunnel;
                dns = _dns;
                _tunnel = null;
                _dns = null;
            }

            var complete = Close(tunnel) & Close(dns);
            try
            {
                lock (_proxyLock)
                {
                    complete &= _runtime.RestoreSystemProxy().TryGetValue(out var report) && report.UnresolvedServices.Count == 0;
                }
            }
            catch (Exception)
            {
                complete = false;
            }

            lock (_guardLock)
            {
                StepGuard(complete ? new GuardTeardownCompleted(id) :
                    new GuardTeardownPartialFailure(id, "Restoration incomplete."));
            }

            return complete ? UnitResult.Success() : new UnavailableError("Guard restoration incomplete.");
        }
    }

    private UnitResult ApplyProxy(SystemProxyApplyRequest request, long epoch)
    {
        if (request.Generation < 0 || request.HttpPort is null && request.SocksPort is null ||
            request.HttpPort is < 1 or > 65535 || request.SocksPort is < 1 or > 65535 ||
            request.BypassHosts.Length > NetworkLimits.MaxBypassHosts ||
            request.BypassHosts.Any(s => string.IsNullOrWhiteSpace(s) || s.Length > NetworkLimits.MaxHostLength || s.Any(char.IsControl)))
        {
            return new InvalidValueError("Invalid proxy settings.");
        }

        lock (_proxyLock)
        {
            return Current(epoch) && _guard.Phase != GuardPhase.Unsealing
                ? _runtime.ApplySystemProxy(request.HttpPort, request.SocksPort, request.BypassHosts, request.Generation)
                : new ConflictError("Unseal invalidated proxy application.");
        }
    }

    private IpcResponseFrame RestoreProxy(string id)
    {
        lock (_proxyLock)
        {
            var result = _runtime.RestoreSystemProxy();
            return result.TryGetValue(out var report)
                ? Reply(id, new(report.RestoredCount, report.PreservedAdminEdits, report.UnresolvedServices),
                    Json.SystemProxyRestoreResponse)
                : Failure(id, result.Error.Code);
        }
    }
}
