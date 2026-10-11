using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Whether this Mac has a global IPv6 address now, for the leak audit: an address in 2000::/3, the range the
/// Internet routes, on an interface that is up and is not loopback. It reads this machine's own interface table
/// and sends nothing.
/// </summary>
/// <remarks>
/// A unique local address, fc00::/7, and a link-local one, fe80::/10, do not count: nothing reaches the Internet
/// from either. The address an engine gives its own tunnel is of the first kind. An interface is not asked what
/// it is for: a global address on any interface that is up is a way out over IPv6.
/// </remarks>
internal sealed class MachineAddresses(Func<IReadOnlyList<MachineInterface>> read, TimeSpan deadline) : IMachineAddresses
{
    /// <summary>How long reading the table may take. It is the system's own and waits for nothing off this machine.</summary>
    internal static readonly TimeSpan TableDeadline = TimeSpan.FromSeconds(1);

    private readonly Lock _gate = new();

    // SECURITY INVARIANT: one read of the table is out at a time. A call into the system cannot be taken back
    // once it is made, so a read that hangs keeps the one thread it hangs on, and never a second, however often
    // the audit is asked for.
    private Task<IReadOnlyList<MachineInterface>>? _out;

    // Whether the read that is out has been given up on. Nobody waits for it again: until it comes back, the
    // table is not read.
    private bool _givenUpOn;

    public async Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Task<IReadOnlyList<MachineInterface>> reading;
        lock (_gate)
        {
            if (_out is null || _out.IsCompleted)
            {
                // Off the caller's thread. Whoever asks while it is out waits for this one.
                _out = Task.Run(read, CancellationToken.None);
                _givenUpOn = false;

                // A read that is given up on may still fail afterwards. Its failure is looked at, so that it is
                // not left for the runtime to find.
                _ = _out.ContinueWith(static late => _ = late.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
            else if (_givenUpOn)
            {
                return MachineIpv6.NotRead;
            }

            reading = _out;
        }

        try
        {
            // Against a deadline. A table that cannot be read, or not in time, is no evidence either way, and
            // is said as that.
            var table = await reading.WaitAsync(deadline, cancellationToken);
            return table.FirstOrDefault(HasGlobalIpv6) is { } found
                ? MachineIpv6.GlobalAddressOn(found.Name)
                : MachineIpv6.NoGlobalAddress;
        }
        catch (TimeoutException)
        {
            lock (_gate)
            {
                _givenUpOn |= ReferenceEquals(_out, reading) && !reading.IsCompleted;
            }

            return MachineIpv6.NotRead;
        }
        catch (Exception) when (reading.IsFaulted)
        {
            // SECURITY INVARIANT: nothing a read of this Mac throws reaches whoever asked. What the system
            // refuses, and a defect in reading it, are both a table that was not read: neither a yes nor a no.
            return MachineIpv6.NotRead;
        }
    }

    internal static bool HasGlobalIpv6(MachineInterface candidate) =>
        candidate.Status == OperationalStatus.Up
        && candidate.Kind != NetworkInterfaceType.Loopback
        && candidate.Addresses.Any(IsGlobalIpv6);

    // 2000::/3: the first three bits are 001. An IPv4 address written as IPv6 is not an IPv6 address.
    private static bool IsGlobalIpv6(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6
        && !address.IsIPv4MappedToIPv6
        && (address.GetAddressBytes()[0] & 0b1110_0000) == 0b0010_0000;
}
