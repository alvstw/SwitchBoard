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
    private readonly Lock _tunnelRouteLock = new();
    private long _unsealEpoch;
    private IGuardTunnelHandle? _tunnel;
    private ISessionDnsHandle? _dns;
    private string? _dnsTarget;
    private IReadOnlyList<NetworkCidr>? _guardRoutes;
    private string? _installedSplitInterface;
    private NetworkManagementPlan? _installedSplitPlan;
    private string? _installedSplitIpv4Gateway;
    private string? _installedSplitIpv6Gateway;
    private SystemProxyPlan? _appliedSystemProxy;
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

    private void ConfigureRecoveredGuard(NetworkManagementPlan plan)
    {
        lock (_guardLock)
        {
            if (StepGuard(new ConfigureGuard(
                    plan.EffectiveGuardMode,
                    plan.GuardFaultPolicy,
                    plan.GuardFaultReleaseTimeout,
                    plan.GuardIpv6Enabled)))
            {
                _dnsTarget = plan.SessionDnsTarget;
                _guardRoutes = plan.GuardTunnelRoutes;
            }
        }
    }

    private UnitResult SetGuard(GuardSetConfigRequest request, long epoch)
    {
        var timeout = TimeSpan.FromSeconds(request.FaultReleaseTimeoutSeconds);
        if (!NetworkGuardFsm.IsValidConfiguration(request.Mode, request.FaultPolicy, timeout))
        {
            return new InvalidValueError("Invalid guard mode, fault policy, or release timeout.");
        }

        if (request.DnsTargetIpv4 is { } target
            && (request.Mode != GuardMode.GuardTunnel || !NetworkPolicyVerifier.IsValidSessionDnsTarget(target)))
        {
            return new InvalidValueError("Expected 127.0.0.1 or a valid synthetic session DNS address.");
        }

        IReadOnlyList<NetworkCidr> routes = request.Mode == GuardMode.GuardTunnel
            ? (request.BlockIpv6
                ? [.. GuardRoutePolicy.GuardIpv4Routes, .. GuardRoutePolicy.GuardIpv6Routes]
                : GuardRoutePolicy.GuardIpv4Routes)
            : [];

        return ReconcileGuardForSettings(
            request.Mode,
            request.FaultPolicy,
            timeout,
            request.BlockIpv6,
            request.DnsTargetIpv4,
            routes,
            epoch,
            allowActiveEngineTeardown: false);
    }

    private UnitResult ReconcileGuardForPlan(NetworkManagementPlan plan, long epoch) =>
        ReconcileGuardForSettings(
            plan.EffectiveGuardMode,
            plan.GuardFaultPolicy,
            plan.GuardFaultReleaseTimeout,
            plan.GuardIpv6Enabled,
            plan.SessionDnsTarget,
            plan.GuardTunnelRoutes,
            epoch,
            allowActiveEngineTeardown: true);

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Validate all guard parameters before any teardown, update fault-policy-only changes in place without
    // dropping the active guard tunnel, and refuse direct out-of-band tunnel teardown while the engine runs.
    private UnitResult ReconcileGuardForSettings(
        GuardMode mode,
        GuardFaultPolicy faultPolicy,
        TimeSpan faultReleaseTimeout,
        bool blockIpv6,
        string? dnsTarget,
        IReadOnlyList<NetworkCidr> guardRoutes,
        long epoch,
        bool allowActiveEngineTeardown)
    {
        if (!NetworkGuardFsm.IsValidConfiguration(mode, faultPolicy, faultReleaseTimeout))
        {
            return new InvalidValueError("Invalid guard mode, fault policy, or release timeout.");
        }

        if (dnsTarget is not null
            && (mode != GuardMode.GuardTunnel || !NetworkPolicyVerifier.IsValidSessionDnsTarget(dnsTarget)))
        {
            return new InvalidValueError("Expected 127.0.0.1 or a valid synthetic session DNS address.");
        }

        bool needsTeardown;
        lock (_guardLock)
        {
            if (!Current(epoch))
            {
                return new ConflictError("Cannot change guard configuration.");
            }

            if (GuardMatchesLocked(mode, faultPolicy, faultReleaseTimeout, blockIpv6, dnsTarget, guardRoutes, epoch))
            {
                _guardRoutes = guardRoutes;
                return UnitResult.Success();
            }

            if (CanUpdateGuardPolicyInPlaceLocked(mode, blockIpv6, dnsTarget, guardRoutes, epoch))
            {
                if (!StepGuard(new ConfigureGuard(mode, faultPolicy, faultReleaseTimeout, blockIpv6)))
                {
                    return new ConflictError("Cannot change guard configuration.");
                }

                _guardRoutes = guardRoutes;
                return UnitResult.Success();
            }

            if (!allowActiveEngineTeardown && (_engine.Phase != EnginePhase.Stopped || _child is not null))
            {
                return new ConflictError("Stop the engine or submit a configuration revision to change active guard routing.");
            }

            needsTeardown = _guard.Phase is not (GuardPhase.Open or GuardPhase.FaultedOpen);
        }

        if (needsTeardown)
        {
            var tornDown = TeardownGuardInternal("reconfigure-guard");
            if (tornDown.IsFailure)
            {
                return tornDown.Error;
            }
        }

        lock (_guardLock)
        {
            if (!Current(epoch) || !StepGuard(new ConfigureGuard(mode, faultPolicy, faultReleaseTimeout, blockIpv6)))
            {
                return new ConflictError("Cannot change guard configuration.");
            }

            _dnsTarget = dnsTarget;
            _guardRoutes = guardRoutes;
        }

        return EnsureGuard(epoch);
    }

    private bool GuardMatchesLocked(
        GuardMode mode,
        GuardFaultPolicy faultPolicy,
        TimeSpan faultReleaseTimeout,
        bool blockIpv6,
        string? dnsTarget,
        IReadOnlyList<NetworkCidr> guardRoutes,
        long epoch)
    {
        if (!Current(epoch) || _guard.Phase == GuardPhase.Unsealing)
        {
            return false;
        }

        if (mode == GuardMode.Off)
        {
            return _guard.ConfiguredMode == GuardMode.Off
                && _guard.Phase == GuardPhase.Open
                && _tunnel is null
                && _dns is null;
        }

        return _guard.ConfiguredMode == GuardMode.GuardTunnel
            && _guard.Phase is GuardPhase.GuardTunnelActive or GuardPhase.HoldingOnFault
            && _guard.FaultPolicy == faultPolicy
            && _guard.EffectiveFaultReleaseTimeout == faultReleaseTimeout
            && _guard.BlockIpv6 == blockIpv6
            && string.Equals(_dnsTarget, dnsTarget, StringComparison.Ordinal)
            && GuardRoutesMatch(_guardRoutes, guardRoutes)
            && _tunnel is { IsDraining: true }
            && _guard.TunnelOpened
            && (dnsTarget is null ? !_guard.ExpectsSessionDns && _dns is null : _guard.ExpectsSessionDns && _dns is not null && _guard.DnsRegistered);
    }

    private bool CanUpdateGuardPolicyInPlaceLocked(
        GuardMode mode,
        bool blockIpv6,
        string? dnsTarget,
        IReadOnlyList<NetworkCidr> guardRoutes,
        long epoch) =>
        Current(epoch)
        && mode == GuardMode.GuardTunnel
        && _guard.ConfiguredMode == GuardMode.GuardTunnel
        && _guard.Phase == GuardPhase.GuardTunnelActive
        && _guard.BlockIpv6 == blockIpv6
        && string.Equals(_dnsTarget, dnsTarget, StringComparison.Ordinal)
        && GuardRoutesMatch(_guardRoutes, guardRoutes)
        && _tunnel is { IsDraining: true }
        && _guard.TunnelOpened
        && (dnsTarget is null ? !_guard.ExpectsSessionDns && _dns is null : _guard.ExpectsSessionDns && _dns is not null && _guard.DnsRegistered);

    private static bool GuardRoutesMatch(IReadOnlyList<NetworkCidr>? current, IReadOnlyList<NetworkCidr> desired) =>
        current is not null && current.Count == desired.Count && current.SequenceEqual(desired);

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
        IReadOnlyList<NetworkCidr> configuredRoutes;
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
            configuredRoutes = _guardRoutes is { Count: > 0 }
                ? _guardRoutes
                : [.. GuardRoutePolicy.GuardIpv4Routes, .. (activation.BlockIpv6 ? GuardRoutePolicy.GuardIpv6Routes : [])];
        }

        var id = activation.OperationId;
        IGuardTunnelHandle? tunnel = null;
        ISessionDnsHandle? dns = null;
        try
        {
            var routes = configuredRoutes
                .Select(static route => RoutePrefix.Create(route.Value).Value)
                .ToArray();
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
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitIpv4Gateway = null;
                _installedSplitIpv6Gateway = null;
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
                    _installedSplitInterface = null;
                    _installedSplitPlan = null;
                    _installedSplitIpv4Gateway = null;
                    _installedSplitIpv6Gateway = null;
                }
            }

            CloseTunnel(tunnel);
            Close(dns);
        }
    }

    private enum SplitRouteAttachState
    {
        Attached = 0,
        RetryPending = 1,
        Failed = 2,
    }

    private readonly record struct SplitRouteAttachOutcome(SplitRouteAttachState State, Error? Error = null)
    {
        public static SplitRouteAttachOutcome Attached { get; } = new(SplitRouteAttachState.Attached);
        public static SplitRouteAttachOutcome Retry(Error error) => new(SplitRouteAttachState.RetryPending, error);
        public static SplitRouteAttachOutcome Fail(Error error) => new(SplitRouteAttachState.Failed, error);
    }

    private async Task<SplitRouteAttachOutcome> VerifyEngineRuntimeBindingsAsync(
        NetworkManagementPlan? plan,
        Child child,
        long epoch,
        CancellationToken ct)
    {
        var splitOutcome = await AttachEngineSplitRoutesAsync(plan, child, epoch, ct);
        if (splitOutcome.State != SplitRouteAttachState.Attached)
        {
            return splitOutcome;
        }

        return VerifySystemProxyListeners(plan, child, epoch);
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Confirms the supervised engine PID owns active loopback TCP LISTEN sockets for every configured System Proxy
    // port before Root declares engine health or points SCPreferences at 127.0.0.1:<port>.
    private SplitRouteAttachOutcome VerifySystemProxyListeners(
        NetworkManagementPlan? plan,
        Child child,
        long epoch)
    {
        if (plan?.SystemProxy is not { } proxy)
        {
            return SplitRouteAttachOutcome.Attached;
        }

        if (child != _child || child.Exit.Task.IsCompleted || !Current(epoch) || _engine.Pid is not { } pid)
        {
            return SplitRouteAttachOutcome.Fail(Interrupted);
        }

        var verified = _runtime.VerifyEngineProxyListeners(pid, proxy.HttpPort, proxy.SocksPort);
        if (verified.IsSuccess)
        {
            return SplitRouteAttachOutcome.Attached;
        }

        return verified.Error is UnavailableError
            ? SplitRouteAttachOutcome.Retry(verified.Error)
            : SplitRouteAttachOutcome.Fail(verified.Error);
    }

    // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
    // Discovers the engine's utun via read-only GET /configs, verifies it directly in the Darwin kernel
    // against the guard interface and expected synthetic-pool IPv4, and installs /(k+1) split routes.
    private async Task<SplitRouteAttachOutcome> AttachEngineSplitRoutesAsync(
        NetworkManagementPlan? plan,
        Child child,
        long epoch,
        CancellationToken ct)
    {
        if (plan is null || !plan.SupervisorManagesEngineSplitRoutes)
        {
            return SplitRouteAttachOutcome.Attached;
        }

        IGuardTunnelHandle? tunnel;
        string guardInterfaceName;
        lock (_guardLock)
        {
            if (!Current(epoch) || _guard.ConfiguredMode != GuardMode.GuardTunnel || _tunnel is not { IsDraining: true } activeTunnel)
            {
                return SplitRouteAttachOutcome.Fail(new UnavailableError("Guard tunnel is not active for engine split routes."));
            }

            tunnel = activeTunnel;
            guardInterfaceName = activeTunnel.InterfaceName;
        }

        // mihomo starts its controller unix socket (applyRoute) before updateTun completes, so an absent
        // or not-yet-ready tun.device during startup is retryable until StartupHealthTimeout expires.
        var deviceResult = await _runtime.Controller.GetTunnelDeviceAsync(ct);
        if (!deviceResult.TryGetValue(out var engineInterfaceName) || string.IsNullOrEmpty(engineInterfaceName))
        {
            return SplitRouteAttachOutcome.Retry(new UnavailableError("Engine tunnel device could not be confirmed."));
        }

        if (child != _child || child.Exit.Task.IsCompleted || !Current(epoch))
        {
            return SplitRouteAttachOutcome.Fail(Interrupted);
        }

        if (plan.ExpectedEngineTunnelIpv4 is not { } expectedIpv4)
        {
            return SplitRouteAttachOutcome.Fail(new UnavailableError("Expected engine tunnel IPv4 address is unavailable."));
        }

        var verified = _runtime.VerifyEngineTunnelInterface(engineInterfaceName, guardInterfaceName, expectedIpv4);
        if (verified.IsFailure)
        {
            return verified.Error is UnavailableError
                ? SplitRouteAttachOutcome.Retry(verified.Error)
                : SplitRouteAttachOutcome.Fail(verified.Error);
        }

        var engineRoutes = plan.EngineTunnelRoutes
            .Select(static cidr => RoutePrefix.Create(cidr.Value).Value)
            .ToArray();
        var excludeRoutes = plan.EngineRouteExclusions
            .Select(static cidr => RoutePrefix.Create(cidr.Value).Value)
            .ToArray();

        string? primaryIpv4Gateway = null;
        string? primaryIpv6Gateway = null;
        var needsIpv4Gateway = false;
        var needsIpv6Gateway = false;
        foreach (var exclude in plan.UserRouteExclusions)
        {
            if (IsMandatoryReservedExclusion(exclude.Value))
            {
                continue;
            }

            if (exclude.IsIpv6)
            {
                needsIpv6Gateway = true;
            }
            else
            {
                needsIpv4Gateway = true;
            }
        }

        if (needsIpv4Gateway || needsIpv6Gateway)
        {
            var gatewaysResult = _runtime.ReadPrimaryGateways(guardInterfaceName, engineInterfaceName);
            if (!gatewaysResult.TryGetValue(out var gateways))
            {
                return SplitRouteAttachOutcome.Fail(new UnavailableError("Primary gateway discovery failed for excluded routes."));
            }

            if ((needsIpv4Gateway && gateways.Ipv4Gateway is null)
                || (needsIpv6Gateway && gateways.Ipv6Gateway is null))
            {
                return SplitRouteAttachOutcome.Fail(new UnavailableError("Required primary gateway is unavailable for excluded routes."));
            }

            primaryIpv4Gateway = gateways.Ipv4Gateway;
            primaryIpv6Gateway = gateways.Ipv6Gateway;
        }

        lock (_tunnelRouteLock)
        {
            lock (_guardLock)
            {
                if (!Current(epoch) || !ReferenceEquals(_tunnel, tunnel) || !tunnel.IsDraining)
                {
                    return SplitRouteAttachOutcome.Fail(Interrupted);
                }

                if (string.Equals(_installedSplitInterface, engineInterfaceName, StringComparison.Ordinal)
                    && Equals(_installedSplitPlan, plan)
                    && string.Equals(_installedSplitIpv4Gateway, primaryIpv4Gateway, StringComparison.Ordinal)
                    && string.Equals(_installedSplitIpv6Gateway, primaryIpv6Gateway, StringComparison.Ordinal)
                    && tunnel.VerifyEngineSplitRoutes())
                {
                    return SplitRouteAttachOutcome.Attached;
                }
            }

            try
            {
                tunnel.RemoveEngineSplitRoutes();
                tunnel.InstallEngineSplitRoutes(
                    engineInterfaceName,
                    engineRoutes,
                    excludeRoutes,
                    primaryIpv4Gateway,
                    primaryIpv6Gateway);
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or ObjectDisposedException)
            {
                lock (_guardLock)
                {
                    _installedSplitInterface = null;
                    _installedSplitPlan = null;
                    _installedSplitIpv4Gateway = null;
                    _installedSplitIpv6Gateway = null;
                }

                return SplitRouteAttachOutcome.Fail(new UnavailableError("Engine split route installation failed."));
            }

            lock (_guardLock)
            {
                _installedSplitInterface = engineInterfaceName;
                _installedSplitPlan = plan;
                _installedSplitIpv4Gateway = primaryIpv4Gateway;
                _installedSplitIpv6Gateway = primaryIpv6Gateway;
            }
        }

        return SplitRouteAttachOutcome.Attached;
    }

    private void DetachEngineSplitRoutes()
    {
        lock (_tunnelRouteLock)
        {
            IGuardTunnelHandle? tunnel;
            lock (_guardLock)
            {
                tunnel = _tunnel;
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitIpv4Gateway = null;
                _installedSplitIpv6Gateway = null;
            }

            if (tunnel is null)
            {
                return;
            }

            try
            {
                tunnel.RemoveEngineSplitRoutes();
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException)
            {
                // Best-effort cleanup during engine stop, exit, or rollback; guard teardown still removes routes on Dispose.
            }
        }
    }

    private static bool IsMandatoryReservedExclusion(string cidr) =>
        cidr is "0.0.0.0/8" or "127.0.0.0/8" or "169.254.0.0/16" or "224.0.0.0/4" or
            "240.0.0.0/4" or "fe80::/10" or "ff00::/8";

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

    private void CloseTunnel(IGuardTunnelHandle? handle)
    {
        if (handle is null)
        {
            return;
        }

        lock (_tunnelRouteLock)
        {
            Close(handle);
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

    private UnitResult TeardownGuardInternal(string reason)
    {
        lock (_teardownLock)
        {
            IGuardTunnelHandle? tunnel;
            ISessionDnsHandle? dns;
            long id;
            lock (_guardLock)
            {
                if (!StepGuard(new UnsealRequested(reason)))
                {
                    return new ConflictError("Obsolete guard teardown.");
                }

                id = _guard.OperationId;
                _faultGeneration++;
                _faultTimer?.Dispose();
                _faultTimer = null;
                tunnel = _tunnel;
                dns = _dns;
                _tunnel = null;
                _dns = null;
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitIpv4Gateway = null;
                _installedSplitIpv6Gateway = null;
            }

            bool tunnelClosed;
            lock (_tunnelRouteLock)
            {
                tunnelClosed = Close(tunnel);
            }

            var complete = tunnelClosed & Close(dns);
            lock (_guardLock)
            {
                StepGuard(complete ? new GuardTeardownCompleted(id) :
                    new GuardTeardownPartialFailure(id, "Guard reconfiguration teardown incomplete."));
            }

            return complete ? UnitResult.Success() : new UnavailableError("Guard restoration incomplete.");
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
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitIpv4Gateway = null;
                _installedSplitIpv6Gateway = null;
            }

            bool tunnelClosed;
            lock (_tunnelRouteLock)
            {
                tunnelClosed = Close(tunnel);
            }

            var complete = tunnelClosed & Close(dns);
            try
            {
                lock (_proxyLock)
                {
                    _appliedSystemProxy = null;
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

    private UnitResult ReconcileSystemProxyForPlan(NetworkManagementPlan plan, long generation, long epoch)
    {
        lock (_proxyLock)
        {
            if (!Current(epoch) || _guard.Phase == GuardPhase.Unsealing)
            {
                return new ConflictError("Unseal invalidated proxy reconciliation.");
            }

            if (plan.SystemProxy is { } proxy)
            {
                if (Equals(_appliedSystemProxy, proxy))
                {
                    return UnitResult.Success();
                }

                // Retire any prior SwitchBoard generation journal cleanly before writing a fresh generation so
                // successive System Proxy revisions and rollbacks never fail on the single-journal invariant.
                var cleared = _runtime.RestoreSystemProxy();
                if (cleared.IsFailure)
                {
                    return cleared.Error;
                }

                if (cleared.Value.UnresolvedServices.Count != 0)
                {
                    return new UnavailableError("Existing system proxy journal could not be retired.");
                }

                _appliedSystemProxy = null;
                var applied = _runtime.ApplySystemProxy(proxy.HttpPort, proxy.SocksPort, proxy.BypassHosts, generation);
                if (applied.IsSuccess)
                {
                    _appliedSystemProxy = proxy;
                }

                return applied;
            }

            var restored = _runtime.RestoreSystemProxy();
            if (restored.IsFailure)
            {
                return restored.Error;
            }

            if (restored.Value.UnresolvedServices.Count != 0)
            {
                return new UnavailableError("System proxy restoration was incomplete.");
            }

            _appliedSystemProxy = null;
            return UnitResult.Success();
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
            if (!Current(epoch) || _guard.Phase == GuardPhase.Unsealing)
            {
                return new ConflictError("Unseal invalidated proxy application.");
            }

            _appliedSystemProxy = null;
            return _runtime.ApplySystemProxy(request.HttpPort, request.SocksPort, request.BypassHosts, request.Generation);
        }
    }

    private IpcResponseFrame RestoreProxy(string id)
    {
        lock (_proxyLock)
        {
            _appliedSystemProxy = null;
            var result = _runtime.RestoreSystemProxy();
            return result.TryGetValue(out var report)
                ? Reply(id, new(report.RestoredCount, report.PreservedAdminEdits, report.UnresolvedServices),
                    Json.SystemProxyRestoreResponse)
                : Failure(id, result.Error.Code);
        }
    }
}
