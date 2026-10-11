using System.Globalization;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// What this Mac says of its own routes: the kernel's route table, asked for in one call, with the neighbours'
/// entries in it, and the lease of the primary link and the router the system resolved for it, each asked of
/// the system's configuration. Each is read by itself: one that cannot be read does not stop the others, and is
/// never a table, a lease, or a router with nothing in it.
/// </summary>
/// <remarks>
/// <para>
/// No program is started, and nothing is sent or changed: the table is a value of the kernel's that any account
/// may read, and the lease and the router are in the configuration the system keeps for every program.
/// </para>
/// <para>
/// Verified on macOS 27.0.1, as a standard account in a login session: the table is handed over, every record
/// of it is of the version and kind this reads, and every record's addresses end where the record ends. On that
/// version an account that is not root is handed no neighbour's entry for an address off this Mac, and the
/// kernel's stand-in, 02:00:00:00:00:00, where a hardware address would be: so what the table says of the
/// gateway's hardware address is, for such an account, that it was not told. That is why the router the system
/// itself resolved is read beside the table: the rules use it only where the kernel's entry does not tell.
/// </para>
/// </remarks>
internal sealed class RouteSource(RouteTableCall table, InterfaceNameCall nameOf, LeaseReader lease, RouterReader router) : IRouteSource
{
    /// <summary>The largest table that is asked for. A Mac's is some tens of kilobytes; one beyond this is not read.</summary>
    internal const int MostTableBytes = 2 * 1024 * 1024;

    public string Name => "route table, lease, and resolved router";

    public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

    public RouteReading Read() => new(ReadTable(), ReadLease(), ReadRouter());

    // SECURITY INVARIANT: unreadable is never "no such route". A call that fails or is refused, a table that is
    // too large or cannot be understood, and a defect here each come to a table that was not read, with the
    // reason, and every check that needs the table then says that it cannot tell.
    private Observed<RouteTable> ReadTable()
    {
        try
        {
            var answer = table(MostTableBytes);
            return answer.Error switch
            {
                0 => RouteTableParser.Parse(answer.Value, nameOf),
                MacRouting.NotPermitted or MacRouting.AccessDenied =>
                    Observed<RouteTable>.Not(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."),
                MacRouting.LargerThanIsRead =>
                    Observed<RouteTable>.Not(RouteNotToldReason.TooMuch, string.Create(CultureInfo.InvariantCulture, $"The kernel's route table is larger than the {MostTableBytes} bytes that are read.")),
                MacRouting.NotEnoughRoom =>
                    Observed<RouteTable>.Not(RouteNotToldReason.Failed, "The kernel's route table kept growing while it was asked for."),
                _ => Observed<RouteTable>.Not(RouteNotToldReason.Failed, string.Create(CultureInfo.InvariantCulture, $"The call failed (error {answer.Error}).")),
            };
        }
        catch (Exception defect)
        {
            return Observed<RouteTable>.Not(RouteNotToldReason.Failed, Defect(defect));
        }
    }

    private Observed<Lease> ReadLease()
    {
        try
        {
            return lease.Read();
        }
        catch (Exception defect)
        {
            return Observed<Lease>.Not(RouteNotToldReason.Failed, Defect(defect));
        }
    }

    private Observed<RouterSaid> ReadRouter()
    {
        try
        {
            return router.Read();
        }
        catch (Exception defect)
        {
            return Observed<RouterSaid>.Not(RouteNotToldReason.Failed, Defect(defect));
        }
    }

    // SECURITY INVARIANT: the source is asked on every version of macOS, one nobody checked included, so a
    // library, a symbol, or a call that is not there must not hurt: it is that part not read, with the reason,
    // and never a failure of whoever asked. Only the kind of failure is said: what an exception says could
    // hold something that was read.
    private static string Defect(Exception defect) => defect is DllNotFoundException or EntryPointNotFoundException
        ? $"This version of macOS does not have the call that reads it ({defect.GetType().Name})."
        : $"Reading it failed in a way that is a defect in SwitchBoard ({defect.GetType().Name}).";
}
