using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Network;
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
    private bool _guardInPlaceUnverified;
    private string? _installedSplitInterface;
    private NetworkManagementPlan? _installedSplitPlan;
    private PrimaryGateways? _installedSplitGateways;
    private SystemProxyPlan? _appliedSystemProxy;
    private bool _systemProxyRestorePending;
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

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Validate all guard parameters before any mutation, update active GuardTunnel settings strictly in place
    // without closing utun_guard or opening a protection gap, and tear down only when explicitly leaving GuardTunnel.
    private UnitResult ReconcileGuardForPlan(NetworkManagementPlan plan, long epoch)
    {
        var mode = plan.EffectiveGuardMode;
        var faultPolicy = plan.GuardFaultPolicy;
        var faultReleaseTimeout = plan.GuardFaultReleaseTimeout;
        var blockIpv6 = plan.GuardIpv6Enabled;
        var dnsTarget = plan.SessionDnsTarget;
        var guardRoutes = plan.GuardTunnelRoutes;

        if (!NetworkGuardFsm.IsValidConfiguration(mode, faultPolicy, faultReleaseTimeout))
        {
            return new InvalidValueError("Invalid guard mode, fault policy, or release timeout.");
        }

        if (dnsTarget is not null
            && (mode != GuardMode.GuardTunnel || !NetworkPolicyVerifier.IsValidSessionDnsTarget(dnsTarget)))
        {
            return new InvalidValueError("Expected 127.0.0.1 or a valid synthetic session DNS address.");
        }

        bool updateActiveInPlace;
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

            if (mode == GuardMode.GuardTunnel
                && _guard.ConfiguredMode == GuardMode.GuardTunnel
                && _guard.Phase is GuardPhase.GuardTunnelActive or GuardPhase.HoldingOnFault)
            {
                updateActiveInPlace = true;
                needsTeardown = false;
            }
            else
            {
                updateActiveInPlace = false;
                needsTeardown = _guard.Phase is not (GuardPhase.Open or GuardPhase.FaultedOpen);
            }
        }

        if (updateActiveInPlace)
        {
            return ReconcileActiveGuardInPlace(faultPolicy, faultReleaseTimeout, blockIpv6, dnsTarget, guardRoutes, epoch);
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

    private UnitResult ReconcileActiveGuardInPlace(
        GuardFaultPolicy faultPolicy,
        TimeSpan faultReleaseTimeout,
        bool blockIpv6,
        string? dnsTarget,
        IReadOnlyList<NetworkCidr> guardRoutes,
        long epoch)
    {
        long opId;
        IGuardTunnelHandle? tunnel;
        ISessionDnsHandle? currentDns;
        string? currentDnsTarget;
        bool currentBlockIpv6;
        IReadOnlyList<NetworkCidr>? currentRoutes;
        bool forceReconcile;

        lock (_guardLock)
        {
            if (!Current(epoch)
                || _guard.Phase is not (GuardPhase.GuardTunnelActive or GuardPhase.HoldingOnFault)
                || _tunnel is not { IsDraining: true } activeTunnel
                || !_guard.TunnelOpened)
            {
                return new ConflictError("Active guard tunnel is unavailable for in-place reconfiguration.");
            }

            opId = _guard.OperationId;
            tunnel = activeTunnel;
            currentDns = _dns;
            currentDnsTarget = _dnsTarget;
            currentBlockIpv6 = _guard.BlockIpv6;
            forceReconcile = _guardInPlaceUnverified;
            currentRoutes = _guardRoutes is { Count: > 0 }
                ? _guardRoutes
                : [.. GuardRoutePolicy.GuardIpv4Routes, .. (currentBlockIpv6 ? GuardRoutePolicy.GuardIpv6Routes : [])];
        }

        var routesChanged = forceReconcile || blockIpv6 != currentBlockIpv6 || !GuardRoutesMatch(currentRoutes, guardRoutes);
        var updatedRoutes = false;
        if (routesChanged)
        {
            var desiredPrefixes = guardRoutes.Select(static route => RoutePrefix.Create(route.Value).Value).ToArray();
            lock (_tunnelRouteLock)
            {
                try
                {
                    tunnel.UpdateGuardRoutes(blockIpv6, desiredPrefixes);
                    updatedRoutes = true;
                }
                catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or ObjectDisposedException)
                {
                    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
                    // Failed route mutation or internal compensation leaves kernel guard routes unverified;
                    // invalidate cached routes and GuardReady so subsequent rollback cannot short-circuit.
                    lock (_guardLock)
                    {
                        if (Current(epoch) && ReferenceEquals(_tunnel, tunnel))
                        {
                            _guardInPlaceUnverified = true;
                            _guardRoutes = null;
                        }
                    }

                    return new UnavailableError("Guard routes could not be updated in place.");
                }
            }
        }

        ISessionDnsHandle? openedDns = null;
        ISessionDnsHandle? dnsToClose = null;
        var attemptedDnsUpdate = false;
        try
        {
            if (currentDns is not null && dnsTarget is not null)
            {
                if (forceReconcile || !string.Equals(currentDnsTarget, dnsTarget, StringComparison.Ordinal))
                {
                    // Mark attempted before calling so a post-write readback failure still restores currentDnsTarget.
                    attemptedDnsUpdate = true;
                    currentDns.UpdateTarget(dnsTarget);
                }
            }
            else if (currentDns is null && dnsTarget is not null)
            {
                if (!_runtime.OpenSessionDns(dnsTarget).TryGetValue(out openedDns))
                {
                    var (routesRestored, dnsRestored) = RollbackInPlaceGuardDelta(
                        epoch, tunnel, updatedRoutes, currentBlockIpv6, currentRoutes, currentDns, attemptedDnsUpdate, currentDnsTarget, openedDns);
                    RecordGuardRollbackVerification(epoch, tunnel, forceReconcile, routesRestored, dnsRestored);
                    return new UnavailableError("Session DNS unavailable.");
                }
            }
            else if (currentDns is not null && dnsTarget is null)
            {
                dnsToClose = currentDns;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or ObjectDisposedException)
        {
            var (routesRestored, dnsRestored) = RollbackInPlaceGuardDelta(
                epoch, tunnel, updatedRoutes, currentBlockIpv6, currentRoutes, currentDns, attemptedDnsUpdate, currentDnsTarget, openedDns);
            RecordGuardRollbackVerification(epoch, tunnel, forceReconcile, routesRestored, dnsRestored);
            return new UnavailableError("Session DNS could not be updated in place.");
        }

        bool committed;
        bool stillOwnsActiveTunnel;
        lock (_guardLock)
        {
            stillOwnsActiveTunnel = Current(epoch) && ReferenceEquals(_tunnel, tunnel) && _guard.OperationId == opId;
            var nextDnsKey = dnsTarget is null ? null : (openedDns?.Key ?? currentDns?.Key);
            committed = stillOwnsActiveTunnel
                && StepGuard(new ReconfigureActiveGuard(opId, faultPolicy, faultReleaseTimeout, blockIpv6, nextDnsKey));
            if (committed)
            {
                _guardInPlaceUnverified = false;
                _dnsTarget = dnsTarget;
                _guardRoutes = guardRoutes;
                if (openedDns is not null)
                {
                    _dns = openedDns;
                }
                else if (dnsTarget is null)
                {
                    _dns = null;
                }

                // Re-arm or cancel the fault-release timer whenever reconfiguration runs in HoldingOnFault.
                if (_guard.Phase == GuardPhase.HoldingOnFault)
                {
                    var generation = ++_faultGeneration;
                    _faultTimer?.Dispose();
                    _faultTimer = _guard.FaultPolicy == GuardFaultPolicy.ReleaseAfterTimeout
                        ? _clock.CreateTimer(_ => Unseal(new GuardFaultTimeoutElapsed(), generation), null,
                            _guard.EffectiveFaultReleaseTimeout, Timeout.InfiniteTimeSpan)
                        : null;
                }
            }
        }

        if (!committed)
        {
            // SECURITY INVARIANT: INV-GUARD-SELFHEAL
            // Run compensation strictly OUTSIDE _guardLock and fence against unseal/teardown so concurrent
            // emergency Unseal (holding _tunnelRouteLock while joining GuardDrainLoop -> Dropped -> _guardLock)
            // can never form an ABBA lock-order deadlock.
            if (stillOwnsActiveTunnel && Current(epoch))
            {
                var (routesRestored, dnsRestored) = RollbackInPlaceGuardDelta(
                    epoch, tunnel, updatedRoutes, currentBlockIpv6, currentRoutes, currentDns, attemptedDnsUpdate, currentDnsTarget, openedDns);
                RecordGuardRollbackVerification(epoch, tunnel, forceReconcile, routesRestored, dnsRestored);
            }
            else
            {
                Close(openedDns);
            }

            return new ConflictError("Cannot commit in-place guard reconfiguration.");
        }

        if (dnsToClose is not null)
        {
            Close(dnsToClose);
        }

        return UnitResult.Success();
    }

    private (bool RoutesRestored, bool DnsRestored) RollbackInPlaceGuardDelta(
        long epoch,
        IGuardTunnelHandle tunnel,
        bool updatedRoutes,
        bool previousBlockIpv6,
        IReadOnlyList<NetworkCidr> previousRoutes,
        ISessionDnsHandle? currentDns,
        bool updatedDnsTarget,
        string? previousDnsTarget,
        ISessionDnsHandle? openedDns)
    {
        var dnsRestored = Close(openedDns);
        if (!Current(epoch))
        {
            return (true, true);
        }

        if (updatedDnsTarget && currentDns is not null)
        {
            if (previousDnsTarget is null)
            {
                dnsRestored = false;
            }
            else
            {
                try
                {
                    currentDns.UpdateTarget(previousDnsTarget);
                }
                catch (Exception)
                {
                    dnsRestored = false;
                }
            }
        }

        var routesRestored = true;
        if (updatedRoutes && Current(epoch))
        {
            var priorPrefixes = previousRoutes.Select(static route => RoutePrefix.Create(route.Value).Value).ToArray();
            lock (_tunnelRouteLock)
            {
                if (!Current(epoch) || !tunnel.IsDraining)
                {
                    return (true, dnsRestored);
                }

                try
                {
                    tunnel.UpdateGuardRoutes(previousBlockIpv6, priorPrefixes);
                }
                catch (Exception)
                {
                    routesRestored = false;
                }
            }
        }

        return (routesRestored, dnsRestored);
    }

    private void RecordGuardRollbackVerification(long epoch, IGuardTunnelHandle tunnel, bool priorUnverified, bool routesRestored, bool dnsRestored)
    {
        lock (_guardLock)
        {
            if (!Current(epoch) || !ReferenceEquals(_tunnel, tunnel))
            {
                return;
            }

            if (priorUnverified || !routesRestored || !dnsRestored)
            {
                _guardInPlaceUnverified = true;
            }

            if (!routesRestored)
            {
                _guardRoutes = null;
            }

            if (!dnsRestored)
            {
                _dnsTarget = null;
            }
        }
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
        if (!Current(epoch) || _guard.Phase == GuardPhase.Unsealing || _guardInPlaceUnverified)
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

    private static bool GuardRoutesMatch(IReadOnlyList<NetworkCidr>? current, IReadOnlyList<NetworkCidr> desired) =>
        current is not null && current.Count == desired.Count && current.SequenceEqual(desired);

    private bool GuardReady(long epoch)
    {
        lock (_guardLock)
        {
            return Current(epoch) && _guard.Phase != GuardPhase.Unsealing && !_guardInPlaceUnverified && (_guard.ConfiguredMode == GuardMode.Off ||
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
                _guardInPlaceUnverified = false;
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitGateways = null;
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
                    _installedSplitGateways = null;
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

        PrimaryGateways? activeGateways = null;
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

            if ((needsIpv4Gateway && gateways.Ipv4 is null)
                || (needsIpv6Gateway && gateways.Ipv6 is null))
            {
                return SplitRouteAttachOutcome.Fail(new UnavailableError("Required primary gateway is unavailable for excluded routes."));
            }

            activeGateways = new PrimaryGateways(
                needsIpv4Gateway ? gateways.Ipv4 : null,
                needsIpv6Gateway ? gateways.Ipv6 : null);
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
                    && Equals(_installedSplitGateways, activeGateways)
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
                    activeGateways?.Ipv4?.Address,
                    activeGateways?.Ipv6?.Address,
                    activeGateways?.Ipv4?.InterfaceIndex ?? 0,
                    activeGateways?.Ipv6?.InterfaceIndex ?? 0);
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or ObjectDisposedException)
            {
                lock (_guardLock)
                {
                    _installedSplitInterface = null;
                    _installedSplitPlan = null;
                    _installedSplitGateways = null;
                }

                return SplitRouteAttachOutcome.Fail(new UnavailableError("Engine split route installation failed."));
            }

            lock (_guardLock)
            {
                _installedSplitInterface = engineInterfaceName;
                _installedSplitPlan = plan;
                _installedSplitGateways = activeGateways;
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
                _installedSplitGateways = null;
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
                _guardInPlaceUnverified = false;
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitGateways = null;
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
    private UnitResult Unseal(GuardEvent evt, long? faultGeneration = null, bool clearDesiredRunning = false)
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
                _guardInPlaceUnverified = false;
                _installedSplitInterface = null;
                _installedSplitPlan = null;
                _installedSplitGateways = null;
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
                    var proxyRestored = _runtime.RestoreSystemProxy().TryGetValue(out var report) && report.UnresolvedServices.Count == 0;
                    _systemProxyRestorePending = !proxyRestored;
                    complete &= proxyRestored;
                }
            }
            catch (Exception)
            {
                lock (_proxyLock)
                {
                    _appliedSystemProxy = null;
                    _systemProxyRestorePending = true;
                }

                complete = false;
            }

            if (clearDesiredRunning)
            {
                PersistDesiredRunningBestEffort(false, expectedEpoch: null);
            }

            lock (_guardLock)
            {
                if (clearDesiredRunning)
                {
                    Interlocked.Increment(ref _unsealEpoch);
                }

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
                if (!_systemProxyRestorePending && Equals(_appliedSystemProxy, proxy))
                {
                    return UnitResult.Success();
                }

                // SECURITY INVARIANT: INV-GUARD-SELFHEAL
                // Retire any prior SwitchBoard generation journal cleanly before writing a fresh generation so
                // successive System Proxy revisions, partial restorations, and rollbacks never skip reapplication.
                _appliedSystemProxy = null;
                var cleared = _runtime.RestoreSystemProxy();
                if (cleared.IsFailure)
                {
                    _systemProxyRestorePending = true;
                    return cleared.Error;
                }

                if (cleared.Value.UnresolvedServices.Count != 0)
                {
                    _systemProxyRestorePending = true;
                    return new UnavailableError("Existing system proxy journal could not be retired.");
                }

                _systemProxyRestorePending = false;
                var applied = _runtime.ApplySystemProxy(proxy.HttpPort, proxy.SocksPort, proxy.BypassHosts, generation);
                if (applied.IsSuccess)
                {
                    _appliedSystemProxy = proxy;
                    _systemProxyRestorePending = false;
                    return applied;
                }

                // Compensate immediately if ApplySystemProxy committed preferences/journal before readback failed.
                _systemProxyRestorePending = true;
                try
                {
                    var comp = _runtime.RestoreSystemProxy();
                    if (comp.IsSuccess && comp.Value.UnresolvedServices.Count == 0)
                    {
                        _systemProxyRestorePending = false;
                    }
                }
                catch (Exception)
                {
                }

                return applied;
            }

            _appliedSystemProxy = null;
            var restored = _runtime.RestoreSystemProxy();
            if (restored.IsFailure)
            {
                _systemProxyRestorePending = true;
                return restored.Error;
            }

            if (restored.Value.UnresolvedServices.Count != 0)
            {
                _systemProxyRestorePending = true;
                return new UnavailableError("System proxy restoration was incomplete.");
            }

            _systemProxyRestorePending = false;
            return UnitResult.Success();
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Reconcile against the durable SystemProxy journal and surface errors or unresolved services on explicit stops.
    // Always invalidate _appliedSystemProxy once restoration is attempted so partial restores never cache stale health.
    private UnitResult RestoreSystemProxyChecked()
    {
        lock (_proxyLock)
        {
            _appliedSystemProxy = null;
            try
            {
                var restored = _runtime.RestoreSystemProxy();
                if (restored.IsFailure)
                {
                    _systemProxyRestorePending = true;
                    return restored.Error;
                }

                if (restored.Value.UnresolvedServices.Count != 0)
                {
                    _systemProxyRestorePending = true;
                    return new UnavailableError("System proxy restoration was incomplete.");
                }

                _systemProxyRestorePending = false;
                return UnitResult.Success();
            }
            catch (Exception)
            {
                _systemProxyRestorePending = true;
                return new UnavailableError("System proxy restoration failed.");
            }
        }
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Best-effort cleanup on crash/startup paths; always invalidates _appliedSystemProxy and tracks pending recovery.
    private void RestoreSystemProxyBestEffort()
    {
        lock (_proxyLock)
        {
            _appliedSystemProxy = null;
            try
            {
                var restored = _runtime.RestoreSystemProxy();
                _systemProxyRestorePending = !(restored.IsSuccess && restored.Value.UnresolvedServices.Count == 0);
            }
            catch (Exception)
            {
                _systemProxyRestorePending = true;
            }
        }
    }

    private IpcResponseFrame RestoreProxy(string id)
    {
        lock (_proxyLock)
        {
            _appliedSystemProxy = null;
            var result = _runtime.RestoreSystemProxy();
            _systemProxyRestorePending = !(result.IsSuccess && result.Value.UnresolvedServices.Count == 0);
            return result.TryGetValue(out var report)
                ? Reply(id, new(report.RestoredCount, report.PreservedAdminEdits, report.UnresolvedServices),
                    Json.SystemProxyRestoreResponse)
                : Failure(id, result.Error.Code);
        }
    }
}
