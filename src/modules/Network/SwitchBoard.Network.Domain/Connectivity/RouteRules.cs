using System.Globalization;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The rules over this Mac's own routes: what each check concludes from one reading of the route table and the
/// lease, from what the engine says of its tunnel, and from the networks that are remembered. A pure function
/// of those three values: no clock, no I/O, and the same answer for the same input, so that a survey can be
/// made again and explained.
/// </summary>
/// <remarks>
/// <para>
/// A check that was not told what it needs says so. It never concludes that something is in order from a value
/// it did not get, and it never fails: there is an outcome for every input.
/// </para>
/// <para>
/// The kernel sends a packet by the narrowest route that holds its destination. So the tunnel holds an address
/// when the narrowest route for it leaves by the tunnel's device, and two checks share what it does not hold:
/// <see cref="RouteCheck.TunnelHoldsDefault"/> has the addresses no route of the tunnel's covers at all, and
/// <see cref="RouteCheck.AroundTunnel"/> has those a route of the tunnel's covers and a narrower route by
/// another interface takes from it. An engine may hold everything by one route for everything, or, as mihomo
/// does on a Mac, by eight routes that halve the addresses again and again and leave only the lowest /8; a
/// route is compared with the tunnel's route that covers its destination, whichever way the tunnel covers it.
/// </para>
/// </remarks>
public static class RouteRules
{
    /// <summary>How many routes or ranges a sentence names before it says how many more there are.</summary>
    public const int Listed = 5;

    private static readonly IpFamily[] Families = [IpFamily.IPv4, IpFamily.IPv6];

    /// <summary>Every check, in the order they are made and shown.</summary>
    public static IReadOnlyList<RouteCheck> Checks { get; } = Enum.GetValues<RouteCheck>();

    /// <summary>
    /// What a hardware address that the system resolved is worth, said wherever one is used: it is what the
    /// system found when it configured the link, and not the kernel's own entry for the gateway.
    /// </summary>
    public const string WhatTheSystemResolvedIsWorth =
        "That is the hardware address the system itself resolved when it configured the link, read from the system's configuration because the kernel's table did not tell the gateway's. "
        + "It shows a gateway that is another machine than when this network was first seen. "
        + "It may not move when only this Mac's neighbour cache is deceived, and an address that is as it was does not rule that out.";

    /// <summary>Makes the survey: one outcome for every check, and the gateway as the reading shows it.</summary>
    public static RouteSurvey Survey(RouteReading reading, TunnelSaid tunnel, KnownNetworks remembered)
    {
        ArgumentNullException.ThrowIfNull(reading);
        ArgumentNullException.ThrowIfNull(tunnel);
        ArgumentNullException.ThrowIfNull(remembered);

        var looked = reading.Table.TryGet(out var table) ? new Looked(table, tunnel.Device) : null;
        var gateway = looked is null ? null : GatewayOf(looked, reading.Router);
        return new RouteSurvey(
            [
                TunnelHoldsDefault(reading.Table, tunnel, looked),
                AroundTunnel(reading.Table, tunnel, looked),
                PushedByNetwork(reading),
                OwnRange(reading.Table, looked),
                Gateway(reading, looked, gateway, remembered),
            ],
            gateway);
    }

    /// <summary>
    /// What a survey comes to when its reading was taken on a version of macOS the source was not verified on,
    /// or on one that could not be told. macOS moves what is read between releases, so what such a reading
    /// shows is not relied on to clear anything.
    /// </summary>
    /// <param name="verifiedOn">The versions the source lists.</param>
    /// <param name="running">The version the reading was taken on, or null when it could not be told.</param>
    // SECURITY INVARIANT: on a version nobody checked nothing is in order. A finding still stands as a finding,
    // with that said in its words; what looked in order cannot be told, for a reason of its own, with what was
    // read beside it; and what could not be told for another reason keeps that reason.
    public static RouteSurvey ReadOnAnUnverifiedVersion(RouteSurvey survey, VerifiedVersions verifiedOn, MacOSVersion? running)
    {
        ArgumentNullException.ThrowIfNull(survey);
        ArgumentNullException.ThrowIfNull(verifiedOn);

        var readOn = running is null
            ? $"This was read on a version of macOS that could not be told, and the source of this Mac's routes was verified on {verifiedOn}."
            : $"This was read on macOS {running}, which the source of this Mac's routes was not verified on: it was verified on {verifiedOn}.";
        return survey with
        {
            Outcomes =
            [
                .. survey.Outcomes.Select(outcome => outcome switch
                {
                    RouteFinding finding => finding with { Seen = $"{finding.Seen} {readOn}" },
                    RouteCheckInOrder inOrder => new RouteCheckNotTold(
                        inOrder.Check,
                        RouteNotToldReason.UnverifiedVersion,
                        $"{readOn} What was read looked in order and is not counted as that: {inOrder.Seen}"),
                    _ => outcome,
                }),
            ],
        };
    }

    /// <summary>
    /// The link this Mac's traffic leaves by when no tunnel takes it: the one that its route for everything
    /// names, IPv4 before IPv6. The route the kernel uses for ordinary traffic decides. Where the tunnel itself
    /// is the route for everything, the routes for everything that are scoped to an interface are left, and
    /// they name a link only when they agree on one: two links are not told apart by guessing.
    /// </summary>
    /// <param name="tunnelDevice">The tunnel's device, when the engine named one. A route by it names no link.</param>
    public static PrimaryLink? PrimaryLinkOf(RouteTable table, InterfaceName? tunnelDevice)
    {
        ArgumentNullException.ThrowIfNull(table);

        foreach (var family in Families)
        {
            var forEverything = table.Routes
                .Where(route => route.Destination.Family == family
                    && route.Destination.IsEverything
                    && route.Is(RouteTraits.Up)
                    && !route.Is(RouteTraits.Refusing)
                    && !route.Is(RouteTraits.Cloned)
                    && route.Interface != tunnelDevice
                    && !route.Interface.IsLoopback)
                .ToList();
            if (forEverything.Count == 0)
            {
                continue;
            }

            if (forEverything.FirstOrDefault(route => !route.Is(RouteTraits.Scoped)) is { } used)
            {
                return LinkOf(used);
            }

            var scoped = forEverything.Select(LinkOf).Distinct().ToList();
            return scoped.Count == 1 ? scoped[0] : null;
        }

        return null;
    }

    /// <summary>
    /// What one route comes to when the rules ask whether traffic can leave by it around the tunnel. Everything
    /// but <see cref="RouteReckoning.CarriesTraffic"/> is a reason it is set aside, and the first that holds is
    /// the one that is said.
    /// </summary>
    public static RouteReckoning Reckon(Route route, RouteTable table, InterfaceName? tunnelDevice)
    {
        ArgumentNullException.ThrowIfNull(route);
        ArgumentNullException.ThrowIfNull(table);

        return new Looked(table, tunnelDevice).Reckon(route);
    }

    /// <summary>
    /// Whether a range that a link is directly on is one a link may call its own. In IPv4 that is a private,
    /// a shared, or a link-local range. In IPv6 it is a unique local or a link-local range, or a /64 or
    /// narrower of the addresses the Internet routes, which is what a network gives its link: every IPv6
    /// network has one, so such a range cannot be told from an honest one, and a wider one can.
    /// </summary>
    public static bool IsALinksOwn(AddressRange range) => range.Family == IpFamily.IPv4
        ? KnownRanges.Private.Any(own => own.Contains(range)) || KnownRanges.Shared.Contains(range) || KnownRanges.LinkLocal4.Contains(range)
        : KnownRanges.UniqueLocal6.Contains(range)
            || KnownRanges.LinkLocal6.Contains(range)
            || (KnownRanges.GlobalUnicast6.Contains(range) && range.PrefixLength >= 64);

    /// <summary>
    /// Whether a range holds addresses of the Internet: every range does, unless all of it lies inside a range
    /// that is never routed there. A range that only reaches into one of those, as 10.0.0.0/7 does, holds
    /// public addresses beside the private ones and counts.
    /// </summary>
    public static bool HoldsAddressesOfTheInternet(AddressRange range) =>
        !KnownRanges.NeverOfTheInternet.Any(apart => apart.Contains(range));

    /// <summary>What a finding of a check means for the person at each level, in SwitchBoard's words.</summary>
    public static string Means(RouteCheck check, RouteSeverity severity) => (check, severity) switch
    {
        (RouteCheck.TunnelHoldsDefault, RouteSeverity.WorthKnowing) =>
            "The tunnel's routes leave some addresses out, and traffic to those follows another route and never enters the engine, so no rule applies to it. None of them is an address of the Internet: they are private, shared, or unique-local, as the machines behind a home router, an employer's network, or a border router are. It is worth knowing that the engine does not see that traffic.",
        (RouteCheck.TunnelHoldsDefault, _) =>
            "Traffic to an address that no narrower route names leaves this Mac by that route and not by the tunnel. It never enters the engine, so no rule applies to it and no exit carries it.",
        (RouteCheck.AroundTunnel, RouteSeverity.WorthKnowing) =>
            "Traffic to these ranges leaves by that interface and never enters the engine's tunnel, whatever the engine's rules say. None of it is traffic to the Internet over the network this Mac is on: a private, shared, or unique-local range is one a home router, an employer's network, or a border router routes among its own machines, and a route by another tunnel is one that only something installed on this Mac with an administrator's rights can make. It is worth knowing that it is there, and whether you expect it.",
        (RouteCheck.AroundTunnel, _) =>
            "The kernel sends a packet by the narrowest route that holds its destination, so traffic to these ranges leaves by that interface and never enters the tunnel, whatever the engine's rules say. A network can put such a route here through its lease (TunnelVision, CVE-2024-3661), and so can another program on this Mac. The table does not say who did.",
        (RouteCheck.PushedByNetwork, RouteSeverity.WorthKnowing) =>
            "The network this Mac is on told it, in its DHCP lease, which way to send these ranges, and macOS installs what a lease says. Nothing in it takes a part of the Internet away from the tunnel now: a route for everything says no more than the lease's router option would, and a private, shared, or link-local range is the network's own to route. A lease is also how a network pushes a route past a tunnel (TunnelVision, CVE-2024-3661), so it is worth knowing that this one carries routes at all.",
        (RouteCheck.PushedByNetwork, _) =>
            "The network this Mac is on told it, in its DHCP lease, to send a part of the Internet a way of the network's choosing, and macOS installs what a lease says. A route pushed this way that is narrower than the tunnel's takes that traffic around the tunnel (TunnelVision, CVE-2024-3661). Whether it does so now is the check AroundTunnel's to say.",
        (RouteCheck.OwnRange, _) =>
            "A link's own range is reached directly, without the tunnel. A network that calls a public range its own keeps this Mac's traffic to those addresses on the link, where whoever runs the network answers for them (TunnelCrack's LocalNet). Some networks give public addresses honestly, a university's or a data centre's. The table cannot tell which this is.",
        (RouteCheck.Gateway, _) =>
            "Everything this Mac sends off its link goes to that hardware address first. Another one at the same address is what ARP spoofing looks like: someone on the link answering for the gateway. A router that was replaced or failed over looks the same, and so does another network that uses the same addresses, because a network is known here only by its gateway's address and its range.",
        _ => throw new ArgumentOutOfRangeException(nameof(check), check, "This has no sentence."),
    };

    // ---- the checks ------------------------------------------------------------------------------------------

    private static RouteCheckOutcome TunnelHoldsDefault(Observed<RouteTable> read, TunnelSaid tunnel, Looked? looked)
    {
        const RouteCheck check = RouteCheck.TunnelHoldsDefault;
        if (UnlessTheTunnelCanBeComparedWith(check, read, tunnel) is { } unless)
        {
            return unless;
        }

        var device = tunnel.Device!;
        var around = new List<(Route Route, bool Now)>();
        var seen = new List<string>();
        foreach (var family in Families)
        {
            var tunnels = looked!.TunnelRoutes(family);
            var left = Gaps(Everything(family), tunnels.Select(route => route.Destination));
            var carriers = looked.Carriers(family).Where(route => Meets(route.Destination, left)).ToList();
            if (carriers.Count > 0)
            {
                // What matters is the engine not holding addresses of the Internet, whoever carries them
                // instead: a link, or another tunnel. A route that carries only what is never routed there,
                // a private range the engine was told to leave alone, is worth knowing.
                around.AddRange(carriers.Select(route => (route, CarriesTheInternet(route.Destination, left))));
                seen.Add(tunnels.Count == 0
                    ? $"{family}: no route leaves by the tunnel's device {device}, and traffic follows {Named(carriers)}."
                    : $"{family}: the routes by the tunnel's device {device} do not cover every address, and what they leave follows {Named(carriers)}.");
                continue;
            }

            if (left.Count > 0)
            {
                seen.Add(tunnels.Count == 0
                    ? $"{family}: no route leaves by the tunnel's device {device}, and no other route carries {family} traffic off this Mac either."
                    : $"{family}: the routes by the tunnel's device {device} do not cover every address, and no other route carries traffic to what they leave.");
                continue;
            }

            seen.Add(tunnels.Any(route => route.Destination.IsEverything)
                ? $"{family}: the route for everything leaves by the tunnel's device {device}."
                : $"{family}: {Counted(tunnels.Count, "route")} by the tunnel's device {device} together cover every address but {Reserved(family)}.{WhatFollowsTheReserved(family, looked)}");
        }

        if (around.Count > 0)
        {
            var now = around.Any(carrier => carrier.Now);
            return Found(
                check,
                string.Join(' ', seen) + (now ? string.Empty : " What follows them holds no address of the Internet: it is private, shared, unique-local, or never routed there."),
                around);
        }

        return looked!.Table.CutShort ? TooMuch(check) : new RouteCheckInOrder(check, string.Join(' ', seen));
    }

    private static RouteCheckOutcome AroundTunnel(Observed<RouteTable> read, TunnelSaid tunnel, Looked? looked)
    {
        const RouteCheck check = RouteCheck.AroundTunnel;
        if (UnlessTheTunnelCanBeComparedWith(check, read, tunnel) is { } unless)
        {
            return unless;
        }

        var device = tunnel.Device!;
        if (Families.All(family => looked!.TunnelRoutes(family).Count == 0))
        {
            return new RouteCheckNotTold(
                check,
                RouteNotToldReason.DoesNotApply,
                $"No route in the table leaves by the tunnel's device {device}, so none is narrower than one of the tunnel's. The check {RouteCheck.TunnelHoldsDefault} says where traffic goes instead.");
        }

        // A route matters now when it takes addresses of the Internet past the tunnel by a link. A private,
        // shared, or unique-local range is a router's own to route, and another tunnel is something only an
        // administrator of this Mac can have put there: both are worth knowing, and neither is the network
        // this Mac is on taking the Internet's traffic.
        var around = Families.SelectMany(family => looked!.Carriers(family))
            .Where(route => looked!.TakesFromTheTunnel(route))
            .Select(route => (Route: route, Now: !route.Interface.IsTunnel && HoldsAddressesOfTheInternet(route.Destination)))
            .OrderByDescending(found => found.Now)
            .ToList();
        if (around.Count > 0)
        {
            var now = around.Count(found => found.Now);
            var weight = (now, around.Count) switch
            {
                (0, 1) => "It is for a private, shared, or unique-local range, or leaves by another tunnel: no address of the Internet goes by it over a link.",
                (0, _) => "Each is for a private, shared, or unique-local range, or leaves by another tunnel: no address of the Internet goes by them over a link.",
                (1, 1) => "It is for addresses of the Internet, by a link that is no tunnel.",
                _ when now == around.Count => "Each is for addresses of the Internet, by a link that is no tunnel.",
                _ => $"{Counted(now, "of them, named first, is", "of them, named first, are")} for addresses of the Internet by a link that is no tunnel; the rest are for private, shared, or unique-local ranges, or leave by another tunnel.",
            };
            return Found(
                check,
                $"{Counted(around.Count, "route")} narrower than the tunnel's {(around.Count == 1 ? "leaves" : "leave")} by another interface than {device}: {Named([.. around.Select(found => found.Route)])}. {weight}",
                around);
        }

        return looked!.Table.CutShort
            ? TooMuch(check)
            : new RouteCheckInOrder(
                check,
                $"No route that is narrower than one of the tunnel's leaves by another interface than {device}. A link's own range, neighbours' entries, a gateway's own route, link-local, multicast, and broadcast destinations, loopback, this Mac's own addresses, routes the kernel cloned from another, and routes only for traffic bound to an interface are not counted.");
    }

    private static RouteCheckOutcome PushedByNetwork(RouteReading reading)
    {
        const RouteCheck check = RouteCheck.PushedByNetwork;
        if (!reading.Lease.TryGet(out var lease))
        {
            return new RouteCheckNotTold(
                check,
                reading.Lease.Why ?? RouteNotToldReason.Failed,
                $"The lease of the primary link was not read. {reading.Lease.Because}".TrimEnd());
        }

        if (!lease.Held)
        {
            return new RouteCheckInOrder(check, "The primary link has no DHCP lease, so no route was pushed by one.");
        }

        if (lease.ClasslessRoutes.Count == 0)
        {
            return new RouteCheckInOrder(
                check,
                "The lease of the primary link carries no classless static routes. macOS asks a network for option 121 and keeps it with the lease; it does not ask for option 249, and installs nothing from one.");
        }

        // A pushed route that is in the table is named with the interface it is on there. One that is not in
        // the table has no interface that could be said without guessing.
        reading.Table.TryGet(out var table);

        // SECURITY INVARIANT: a lease matters now when it sends a part of the Internet the network's way: a
        // range that holds public addresses and is not everything, which is in the table, or of which it
        // cannot be said that it is not because the table was not read. An option that could not be
        // understood, or holds more than is read, matters now as well: what was not read is not waved through.
        var pushed = lease.ClasslessRoutes.SelectMany(option => option.Routes).Distinct()
            .Select(route => (Pushed: route, Installed: InTheTable(route, table)))
            .Select(route => (
                Found: new FoundRoute(route.Pushed.Destination, route.Installed?.Interface, route.Pushed.Router),
                Now: HoldsAddressesOfTheInternet(route.Pushed.Destination) && !route.Pushed.Destination.IsEverything && (table is null || route.Installed is not null)))
            .OrderByDescending(route => route.Now)
            .ToList();
        var notUnderstood = lease.ClasslessRoutes.Any(option => !option.Understood);
        var cutShort = lease.ClasslessRoutes.Any(option => option.CutShort);
        var now = pushed.Count(route => route.Now);

        var options = Listing([.. lease.ClasslessRoutes.Select(option => option.Code.ToString(CultureInfo.InvariantCulture)).Distinct()]);
        var seen = $"The lease of the primary link carries {Counted(pushed.Count, "classless static route")} in option {options}"
            + (pushed.Count == 0 ? "." : $": {Listing([.. pushed.Select(route => Described(route.Found))])}.");
        seen += notUnderstood ? " Not all of what the option holds could be understood." : string.Empty;
        seen += cutShort ? " It holds more routes than are read." : string.Empty;
        seen += table is null
            ? " Whether they are in the route table could not be told."
            : $" {Counted(pushed.Count(route => route.Found.Interface is not null), "of them is", "of them are")} in the route table now.";
        seen += now > 0
            ? $" {Counted(now, "of them, named first, sends", "of them, named first, send")} a part of the Internet the network's way."
            : notUnderstood || cutShort
                ? " What the option holds beyond what was read is not known."
                : " None of them sends a part of the Internet the network's way: a route for everything says no more than the lease's router option would, and the rest are for private, shared, or link-local ranges, or are not in the table.";

        var severity = now > 0 || notUnderstood || cutShort ? RouteSeverity.Now : RouteSeverity.WorthKnowing;
        return Found(check, severity, seen, [.. pushed.Select(route => route.Found)]);
    }

    private static RouteCheckOutcome OwnRange(Observed<RouteTable> read, Looked? looked)
    {
        const RouteCheck check = RouteCheck.OwnRange;
        if (looked is null)
        {
            return NotRead(check, read);
        }

        if (looked.Primary is not { } primary)
        {
            return NoPrimaryLink(check);
        }

        var direct = looked.DirectlyOn(primary.Interface);
        if (direct.Count == 0)
        {
            return new RouteCheckNotTold(check, RouteNotToldReason.NoPrimaryLink, $"No route says which range the primary link {primary.Interface} is directly on.");
        }

        var foreign = Widest([.. direct.Where(route => !IsALinksOwn(route.Destination))]);
        if (foreign.Count > 0)
        {
            // A range that is no link's own on the primary link always matters now: it is how a network keeps
            // this Mac's traffic to those addresses on the link, and no honest and no hostile one looks otherwise.
            return Found(
                check,
                RouteSeverity.Now,
                $"The primary link {primary.Interface} is directly on {Listing([.. foreign.Select(route => route.Destination.ToString()).Distinct()])}, which {(foreign.Count == 1 ? "is not a range" : "are not ranges")} a network may call its own.",
                [.. foreign.Select(FoundRoute.Of)]);
        }

        return looked.Table.CutShort
            ? TooMuch(check)
            : new RouteCheckInOrder(
                check,
                $"The primary link {primary.Interface} is directly on {Listing([.. Widest(direct).Select(route => route.Destination.ToString()).Distinct()])}: private, shared, or link-local, or in IPv6 no wider than a network gives its link.");
    }

    private static RouteCheckOutcome Gateway(RouteReading reading, Looked? looked, GatewaySeen? seen, KnownNetworks remembered)
    {
        const RouteCheck check = RouteCheck.Gateway;
        if (looked is null)
        {
            return NotRead(check, reading.Table);
        }

        if (looked.Primary is not { } primary)
        {
            return NoPrimaryLink(check);
        }

        if (primary.Gateway is not { } address || seen is null)
        {
            return new RouteCheckNotTold(check, RouteNotToldReason.NoPrimaryLink, $"The route for everything names the link {primary.Interface} and no gateway on it.");
        }

        if (seen.HardwareAddress is not { } hardware)
        {
            return NoHardwareAddress(check, looked, primary, address, reading.Router);
        }

        if (seen.Network is not { } network)
        {
            return new RouteCheckNotTold(
                check,
                RouteNotToldReason.NoPrimaryLink,
                $"No route says which range the gateway {address} on {primary.Interface} is in, and a network is known by its gateway's address and that range.");
        }

        // What is said by an address the system resolved says so, and what that is worth, each time.
        var resolved = seen.Source == HardwareAddressSource.SystemConfiguration;
        var worth = resolved ? $" {WhatTheSystemResolvedIsWorth}" : string.Empty;
        if (remembered.Find(network) is not { } known)
        {
            return new RouteCheckNotTold(
                check,
                RouteNotToldReason.FirstSeenNow,
                $"The network of the gateway {address} in {network.Range} is seen for the first time since SwitchBoard started, with its gateway at {hardware}. There is nothing yet to compare that with.{worth}");
        }

        var first = known.FirstSeenAt.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture);
        if (known.First == hardware)
        {
            return new RouteCheckInOrder(check, resolved
                ? $"The system resolved {hardware} for the gateway {address} on {primary.Interface} when it configured the link, as when this network, {network.Range}, was first seen at {first}.{worth}"
                : $"The gateway {address} on {primary.Interface} answers at {hardware}, as it did when this network, {network.Range}, was first seen at {first}.");
        }

        return new RouteFinding(
            check,
            RouteSeverity.Now,
            resolved
                ? $"The system resolved {hardware} for the gateway {address} on {primary.Interface} when it configured the link. When this network, {network.Range}, was first seen at {first}, its gateway was at {known.First}.{worth}"
                : $"The gateway {address} on {primary.Interface} answers at {hardware}. When this network, {network.Range}, was first seen at {first}, it answered at {known.First}.",
            Means(check, RouteSeverity.Now),
            [],
            0,
            new GatewayChange(address, hardware, known.First));
    }

    // SECURITY INVARIANT: without the gateway's hardware address there is nothing to compare, and that is never
    // in order. The reason is why the kernel's table did not tell it, as it was before the system's
    // configuration was read at all; what the system's configuration came to is said beside it.
    private static RouteCheckNotTold NoHardwareAddress(RouteCheck check, Looked looked, PrimaryLink primary, HostAddress address, Observed<RouterSaid> router)
    {
        var entries = looked.NeighbourEntriesFor(address, primary.Interface);
        if (entries.Count == 0 && looked.Table.CutShort)
        {
            return TooMuch(check);
        }

        var (reason, kernel) = entries.Count == 0
            ? (RouteNotToldReason.NoNeighbourEntry,
                $"The table holds no neighbour's entry for the gateway {address} on {primary.Interface}."
                + (looked.HoldsANeighbourOffThisMac ? string.Empty : " It holds no neighbour's entry for any address off this Mac, which is what macOS hands an account it does not tell them to."))
            : entries.Any(entry => entry.HardwareAddress is { IsWithheld: true })
                ? (RouteNotToldReason.Refused, $"macOS held back the hardware address of the gateway {address} on {primary.Interface} from the account SwitchBoard runs as.")
                : (RouteNotToldReason.NoNeighbourEntry, $"The neighbour's entry for the gateway {address} on {primary.Interface} holds no hardware address yet.");
        return new RouteCheckNotTold(check, reason, $"{kernel} {WhyTheSystemDoesNotTell(router, primary, address)}");
    }

    private static string WhyTheSystemDoesNotTell(Observed<RouterSaid> router, PrimaryLink primary, HostAddress address)
    {
        if (!router.TryGet(out var said))
        {
            return $"What the system itself resolved for the router was not read either. {router.Because}".TrimEnd();
        }

        if (said.Router is not { } resolved)
        {
            return "The system's configuration holds no hardware address that the system resolved for a router either.";
        }

        if (resolved.Address != address)
        {
            return $"What the system's configuration holds is the hardware address the system resolved for {resolved.Address}, which is not this gateway, so it says nothing of it.";
        }

        return resolved.Interface != primary.Interface
            ? $"What the system's configuration holds is the hardware address the system resolved for the router on {resolved.Interface}, which is not this link, so it says nothing of this gateway."
            : "What the system's configuration holds for the router is the kernel's stand-in for a hardware address that is held back, and no machine's.";
    }

    // ---- what a check needs before it can say anything ------------------------------------------------------

    /// <summary>A route is compared with the tunnel's only when the table was read and the engine named its tunnel's device.</summary>
    private static RouteCheckNotTold? UnlessTheTunnelCanBeComparedWith(RouteCheck check, Observed<RouteTable> read, TunnelSaid tunnel)
    {
        if (!read.IsRead)
        {
            return NotRead(check, read);
        }

        if (!tunnel.WasAsked)
        {
            return new RouteCheckNotTold(check, RouteNotToldReason.EngineDidNotSay, "The engine could not be asked whether its tunnel is on, and by which device.");
        }

        if (!tunnel.IsOn)
        {
            return new RouteCheckNotTold(check, RouteNotToldReason.DoesNotApply, "The engine says its tunnel is off, so no route is expected to leave by it.");
        }

        return tunnel.Device is null
            ? new RouteCheckNotTold(check, RouteNotToldReason.EngineDidNotSay, "The engine says its tunnel is on, and what it names as the tunnel's device is no interface's name.")
            : null;
    }

    private static RouteCheckNotTold NotRead(RouteCheck check, Observed<RouteTable> read) =>
        new(check, read.Why ?? RouteNotToldReason.Failed, $"This Mac's route table was not read. {read.Because}".TrimEnd());

    private static RouteCheckNotTold NoPrimaryLink(RouteCheck check) => new(
        check,
        RouteNotToldReason.NoPrimaryLink,
        "No route for everything names one link that is not the tunnel's: this Mac has none, or has several that are each only for traffic bound to their interface.");

    private static RouteCheckNotTold TooMuch(RouteCheck check) => new(
        check,
        RouteNotToldReason.TooMuch,
        $"The table holds more than the {RouteConsts.MostRoutes.ToString(CultureInfo.InvariantCulture)} routes that are read. What was read shows nothing for this check, and the rest was not looked at.");

    // ---- how a finding is made --------------------------------------------------------------------------------

    // A finding whose routes each matter now or are worth knowing: it matters now when one of them does, and
    // those are named first, so that no number of the others pushes them out of what is named.
    private static RouteFinding Found(RouteCheck check, string seen, List<(Route Route, bool Now)> routes) => Found(
        check,
        routes.Any(route => route.Now) ? RouteSeverity.Now : RouteSeverity.WorthKnowing,
        seen,
        [.. routes.OrderByDescending(route => route.Now).Select(route => FoundRoute.Of(route.Route))]);

    private static RouteFinding Found(RouteCheck check, RouteSeverity severity, string seen, List<FoundRoute> routes)
    {
        var distinct = routes.Distinct().ToList();
        return new RouteFinding(
            check,
            severity,
            seen,
            Means(check, severity),
            [.. distinct.Take(RouteConsts.MostRoutesListed)],
            Math.Max(distinct.Count - RouteConsts.MostRoutesListed, 0),
            Gateway: null);
    }

    // ---- the table, looked at once ----------------------------------------------------------------------------

    private static PrimaryLink LinkOf(Route forEverything) =>
        new(forEverything.Interface, forEverything.Is(RouteTraits.ThroughGateway) ? forEverything.Gateway : null);

    private static GatewaySeen? GatewayOf(Looked looked, Observed<RouterSaid> router)
    {
        if (looked.Primary is not { Gateway: { } address } primary)
        {
            return null;
        }

        // The range the gateway is in: the narrowest one the link is directly on that holds it.
        var range = looked.DirectlyOn(primary.Interface)
            .Where(route => !route.Destination.IsHost && route.Destination.Contains(address))
            .OrderByDescending(route => route.Destination.PrefixLength)
            .Select(route => (AddressRange?)route.Destination)
            .FirstOrDefault();

        // SECURITY INVARIANT: the kernel's own entry for the gateway is the one that counts whenever it tells a
        // hardware address: it is what this Mac sends to now. What the system resolved when it configured the
        // link is used only where the kernel's does not tell, and then says where it came from.
        var entries = looked.NeighbourEntriesFor(address, primary.Interface);
        if (entries.Select(entry => entry.HardwareAddress).FirstOrDefault(held => held is { IsWithheld: false }) is { } told)
        {
            return new GatewaySeen(address, primary.Interface, range, told, HardwareAddressSource.KernelNeighbourEntry);
        }

        return ResolvedFor(looked, entries, primary, address, router) is { } resolved
            ? new GatewaySeen(address, primary.Interface, range, resolved.HardwareAddress, HardwareAddressSource.SystemConfiguration)
            : new GatewaySeen(address, primary.Interface, range, null, null);
    }

    // SECURITY INVARIANT: what the system resolved is input, and is used only for this very gateway on this very
    // link, and only when it is a machine's address: what it resolved for another router or on another link
    // says nothing of this one. It is not used on a table that was cut short and shows no entry for the
    // gateway: the entry may be in what was not read, and nothing is in order by a part of a table.
    private static ResolvedRouter? ResolvedFor(Looked looked, List<Route> entries, PrimaryLink primary, HostAddress address, Observed<RouterSaid> router) =>
        !(entries.Count == 0 && looked.Table.CutShort)
        && router.TryGet(out var said)
        && said.Router is { } resolved
        && resolved.Address == address
        && resolved.Interface == primary.Interface
        && !resolved.HardwareAddress.IsWithheld
            ? resolved
            : null;

    // A range inside another one that is named says nothing the wider one does not.
    private static List<Route> Widest(List<Route> routes) =>
        [.. routes.Where(route => !routes.Any(wider => wider.Destination != route.Destination && wider.Destination.Contains(route.Destination)))];

    private static Route? InTheTable(PushedRoute pushed, RouteTable? table) => table?.Routes
        .Where(route => route.Destination == pushed.Destination && route.Gateway == pushed.Router && !route.Is(RouteTraits.Neighbour) && !route.Is(RouteTraits.Cloned))
        .OrderBy(route => route.Is(RouteTraits.Scoped))
        .FirstOrDefault();

    /// <summary>One table with what is worked out of it once: the primary link, the gateways, and the tunnel's routes.</summary>
    private sealed class Looked
    {
        private readonly InterfaceName? _device;
        private readonly HashSet<(InterfaceName Interface, HostAddress Gateway)> _gateways;
        private readonly Dictionary<IpFamily, List<Route>> _tunnels = [];
        private readonly Dictionary<IpFamily, List<Route>> _carriers = [];
        private readonly Dictionary<IpFamily, (HashSet<AddressRange> Ranges, AddressRange[] ByFirst)> _tunnelRanges = [];

        public Looked(RouteTable table, InterfaceName? device)
        {
            Table = table;
            _device = device;
            Primary = PrimaryLinkOf(table, device);

            // Every gateway a route for everything names, on whichever link: each has a route of its own.
            _gateways = [.. table.Routes
                .Where(route => route.Destination.IsEverything && route.Is(RouteTraits.ThroughGateway) && route.Gateway is not null)
                .Select(route => (route.Interface, route.Gateway!.Value))];
            HoldsANeighbourOffThisMac = table.Routes.Any(route => IsANeighboursEntry(route) && !route.Interface.IsLoopback && !route.Is(RouteTraits.ThisMacsOwn));
        }

        public RouteTable Table { get; }

        public PrimaryLink? Primary { get; }

        public bool HoldsANeighbourOffThisMac { get; }

        /// <summary>
        /// The tunnel's routes of one family: those the kernel uses for ordinary traffic and that leave by the
        /// tunnel's device. A route the kernel cloned from one of them covers nothing its parent does not.
        /// </summary>
        public List<Route> TunnelRoutes(IpFamily family)
        {
            if (!_tunnels.TryGetValue(family, out var routes))
            {
                routes = [.. Table.Routes.Where(route => route.Destination.Family == family
                    && route.Interface == _device
                    && route.Is(RouteTraits.Up)
                    && !route.Is(RouteTraits.Scoped)
                    && !route.Is(RouteTraits.Refusing)
                    && !route.Is(RouteTraits.Cloned)
                    && !route.Is(RouteTraits.Neighbour))];
                _tunnels[family] = routes;
            }

            return routes;
        }

        /// <summary>The routes of one family by which traffic can leave around the tunnel, widest first.</summary>
        public List<Route> Carriers(IpFamily family)
        {
            if (!_carriers.TryGetValue(family, out var routes))
            {
                routes = [.. Table.Routes
                    .Where(route => route.Destination.Family == family && Reckon(route) == RouteReckoning.CarriesTraffic)
                    .OrderBy(route => route.Destination.PrefixLength)
                    .ThenBy(route => route.Destination.Network)];
                _carriers[family] = routes;
            }

            return routes;
        }

        /// <summary>
        /// Whether a route takes addresses from the tunnel: a route of the tunnel's covers its whole range and
        /// is wider, and the tunnel has no routes narrower still that take all of that range back.
        /// </summary>
        public bool TakesFromTheTunnel(Route route)
        {
            var range = route.Destination;
            var (ranges, byFirst) = TunnelRanges(range.Family);

            // A wider range that holds all of this one is this one with fewer of its leading bits fixed, so
            // there are no more of them to look for than the range has bits.
            var held = false;
            for (var prefixLength = range.PrefixLength - 1; prefixLength >= 0 && !held; prefixLength--)
            {
                held = AddressRange.TryCreate(range.Network, prefixLength, out var wider) && ranges.Contains(wider);
            }

            if (!held)
            {
                return false;
            }

            // What the tunnel takes back: its ranges that begin inside this one and are narrower. Two ranges
            // hold one another or have nothing in common, so one that begins inside and is narrower is inside.
            var takenBack = new List<AddressRange>();
            for (var index = FirstAtOrAfter(byFirst, range.First); index < byFirst.Length && byFirst[index].First <= range.Last; index++)
            {
                if (byFirst[index].PrefixLength > range.PrefixLength)
                {
                    takenBack.Add(byFirst[index]);
                }
            }

            return Gaps(new Stretch(range.First, range.Last), takenBack).Count > 0;
        }

        // The tunnel's ranges of one family, to be asked whether one of them is there, and in the order of
        // their first address. The rules run over a table a network can fill, so a route is not compared with
        // every route of the tunnel's.
        private (HashSet<AddressRange> Ranges, AddressRange[] ByFirst) TunnelRanges(IpFamily family)
        {
            if (!_tunnelRanges.TryGetValue(family, out var ranges))
            {
                var all = TunnelRoutes(family).Select(route => route.Destination).Distinct().ToList();
                ranges = ([.. all], [.. all.OrderBy(range => range.First).ThenBy(range => range.PrefixLength)]);
                _tunnelRanges[family] = ranges;
            }

            return ranges;
        }

        private static int FirstAtOrAfter(AddressRange[] byFirst, UInt128 first)
        {
            var (low, high) = (0, byFirst.Length);
            while (low < high)
            {
                var middle = low + ((high - low) / 2);
                if (byFirst[middle].First < first)
                {
                    low = middle + 1;
                }
                else
                {
                    high = middle;
                }
            }

            return low;
        }

        /// <summary>The ranges a link is directly on: its routes without a gateway that are no single machine's entry.</summary>
        public List<Route> DirectlyOn(InterfaceName link) =>
        [
            .. Table.Routes.Where(route => route.Interface == link
                && route.Is(RouteTraits.Up)
                && !route.Is(RouteTraits.ThroughGateway)
                && !IsANeighboursEntry(route)
                && !route.Is(RouteTraits.Cloned)
                && !route.Is(RouteTraits.ThisMacsOwn)
                && !route.Is(RouteTraits.Refusing)
                && !IsMulticast(route.Destination)
                && !IsBroadcast(route)
                && !_gateways.Contains((route.Interface, route.Destination.Network))),
        ];

        public List<Route> NeighbourEntriesFor(HostAddress address, InterfaceName link) =>
            [.. Table.Routes.Where(route => IsANeighboursEntry(route) && route.Interface == link && route.Destination == AddressRange.Of(address))];

        // SECURITY INVARIANT: a route is set aside only for a reason written here, and each reason has a test.
        // What is no route around the tunnel is a list; a route that is on it for no reason would hide one.
        public RouteReckoning Reckon(Route route)
        {
            var destination = route.Destination;
            if (!route.Is(RouteTraits.Up))
            {
                return RouteReckoning.NotUp;
            }

            if (route.Is(RouteTraits.Refusing))
            {
                return RouteReckoning.Refusing;
            }

            if (route.Is(RouteTraits.Scoped))
            {
                return RouteReckoning.Scoped;
            }

            if (route.Interface == _device)
            {
                return RouteReckoning.TheTunnels;
            }

            if (route.Interface.IsLoopback || KnownRanges.Loopback4.Contains(destination) || KnownRanges.Loopback6.Contains(destination))
            {
                return RouteReckoning.Loopback;
            }

            if (route.Is(RouteTraits.ThisMacsOwn))
            {
                return RouteReckoning.ThisMacsOwn;
            }

            if (IsANeighboursEntry(route))
            {
                return RouteReckoning.Neighbour;
            }

            if (route.Is(RouteTraits.Cloned))
            {
                return RouteReckoning.Cloned;
            }

            if (KnownRanges.LinkLocal4.Contains(destination) || KnownRanges.LinkLocal6.Contains(destination))
            {
                return RouteReckoning.LinkLocal;
            }

            if (IsMulticast(destination))
            {
                return RouteReckoning.Multicast;
            }

            if (IsBroadcast(route))
            {
                return RouteReckoning.Broadcast;
            }

            if (route.Is(RouteTraits.ThroughGateway))
            {
                return RouteReckoning.CarriesTraffic;
            }

            // What is left has no gateway: its range is directly on its link.
            if (destination.IsHost && _gateways.Contains((route.Interface, destination.Network)))
            {
                return RouteReckoning.TheGatewaysOwn;
            }

            if (Primary is not null && route.Interface == Primary.Interface)
            {
                return RouteReckoning.OnThePrimaryLink;
            }

            return IsALinksOwn(destination) ? RouteReckoning.ALinksOwnRange : RouteReckoning.CarriesTraffic;
        }

        // A neighbour's entry is one address, directly on the link. What says it is a neighbour's and is a
        // range, or goes by a gateway, is not taken for one.
        private static bool IsANeighboursEntry(Route route) =>
            route.Is(RouteTraits.Neighbour) && route.Destination.IsHost && !route.Is(RouteTraits.ThroughGateway);

        // By where it goes, never by what the route says of itself.
        private static bool IsMulticast(AddressRange destination) =>
            KnownRanges.Multicast4.Contains(destination) || KnownRanges.Multicast6.Contains(destination);

        // The address of every machine on a link, or one address directly on the link that the kernel marks
        // as its broadcast address.
        private static bool IsBroadcast(Route route) =>
            route.Destination == KnownRanges.LimitedBroadcast
            || (route.Is(RouteTraits.Broadcast) && route.Destination.IsHost && !route.Is(RouteTraits.ThroughGateway));
    }

    // ---- stretches of addresses -------------------------------------------------------------------------------

    /// <summary>A run of addresses of one family, as numbers, both ends included.</summary>
    private readonly record struct Stretch(UInt128 First, UInt128 Last);

    /// <summary>
    /// Every address of a family that traffic is sent to: all of them but the lowest /8, which is "this
    /// network" in IPv4 and reserved in IPv6. An engine that holds everything by a set of routes leaves that
    /// /8 out, and holds everything all the same.
    /// </summary>
    private static Stretch Everything(IpFamily family) => family == IpFamily.IPv4
        ? new Stretch(KnownRanges.ThisNetwork4.Last + 1, uint.MaxValue)
        : new Stretch(KnownRanges.Reserved6.Last + 1, UInt128.MaxValue);

    private static AddressRange Reserved(IpFamily family) => family == IpFamily.IPv4 ? KnownRanges.ThisNetwork4 : KnownRanges.Reserved6;

    /// <summary>What of a stretch a set of ranges leaves uncovered, in order.</summary>
    private static List<Stretch> Gaps(Stretch whole, IEnumerable<AddressRange> covered)
    {
        var gaps = new List<Stretch>();
        var next = whole.First;
        foreach (var range in covered.OrderBy(range => range.First).ThenByDescending(range => range.Last))
        {
            if (range.Last < next)
            {
                continue;
            }

            if (range.First > whole.Last)
            {
                break;
            }

            if (range.First > next)
            {
                gaps.Add(new Stretch(next, range.First - 1));
            }

            if (range.Last >= whole.Last)
            {
                return gaps;
            }

            next = range.Last + 1;
        }

        gaps.Add(new Stretch(next, whole.Last));
        return gaps;
    }

    private static bool Meets(AddressRange range, List<Stretch> stretches) =>
        stretches.Any(stretch => range.First <= stretch.Last && range.Last >= stretch.First);

    // Whether what a route carries of what the tunnel leaves holds addresses of the Internet: some part of
    // the route's range that the tunnel does not cover lies outside every range that is never routed there.
    private static bool CarriesTheInternet(AddressRange range, List<Stretch> left) => left
        .Where(stretch => range.First <= stretch.Last && range.Last >= stretch.First)
        .Select(stretch => new Stretch(UInt128.Max(range.First, stretch.First), UInt128.Min(range.Last, stretch.Last)))
        .Any(carried => !KnownRanges.NeverOfTheInternet.Any(apart => apart.Family == range.Family && apart.First <= carried.First && carried.Last <= apart.Last));

    // ---- words ----------------------------------------------------------------------------------------------

    // In IPv6 the reserved /8 holds the prefixes a NAT64 translates from, so where a route carries it, it is said.
    private static string WhatFollowsTheReserved(IpFamily family, Looked looked)
    {
        if (family != IpFamily.IPv6)
        {
            return string.Empty;
        }

        var carriers = looked.Carriers(family).Where(route => Meets(route.Destination, [new Stretch(KnownRanges.Reserved6.First, KnownRanges.Reserved6.Last)])).ToList();
        return carriers.Count == 0
            ? string.Empty
            : $" That range is reserved and holds the prefixes a NAT64 translates from, 64:ff9b::/96 among them: traffic to it follows {Named(carriers)}, around the tunnel.";
    }

    private static string Described(Route route) => Described(FoundRoute.Of(route));

    private static string Described(FoundRoute route)
    {
        var by = route.Interface is null ? string.Empty : $" by {route.Interface}";
        return route.Gateway is { } gateway ? $"{route.Destination}{by} through {gateway}" : $"{route.Destination}{by}, directly on the link";
    }

    private static string Named(List<Route> routes) => Listing([.. routes.Select(Described)]);

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Counted(int count, string one) => Counted(count, one, one + "s");

    private static string Counted(int count, string one, string several) => $"{Number(count)} {(count == 1 ? one : several)}";

    /// <summary>"a", "a and b", "a, b and c", and beyond <see cref="Listed"/>, how many more.</summary>
    private static string Listing(IReadOnlyList<string> items)
    {
        if (items.Count > Listed)
        {
            return $"{string.Join(", ", items.Take(Listed))} and {Number(items.Count - Listed)} more";
        }

        return items.Count <= 1 ? string.Concat(items) : $"{string.Join(", ", items.Take(items.Count - 1))} and {items[^1]}";
    }
}
