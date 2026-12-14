using System.Buffers.Binary;
using System.Net;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>Reads a bounded NET_RT_DUMP snapshot without opening a routing socket.</summary>
public sealed partial class MacRouteTableReader(TimeProvider clock) : IRouteSurveyGateway
{
    private const int MaxBytes = 16 * 1024 * 1024;
    private const int MaxAttempts = 3;
    private const int Enomem = 12;
    private const int HeaderSize = 92; // Darwin net/route.h, struct rt_msghdr
    private const int Inet = 2, Inet6 = 30, Link = 18;
    private const int Up = 1, Host = 4, Reject = 8, Blackhole = 0x1000, Scoped = 0x1000000;

    public async ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken = default)
    {
        var result = await ObserveStructuredRoutesAsync(cancellationToken: cancellationToken);
        return result.Map<IReadOnlyList<string>>(snapshot => snapshot.Routes.Select(route =>
            $"{route.Destination} via {route.Gateway} dev {route.InterfaceName} [{route.Flags}]").ToArray());
    }

    public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(
        int maxRoutes = 2048, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (maxRoutes < 1)
        {
            return ValueTask.FromResult<Result<RouteSurveySnapshot>>(new InvalidValueError("Expected a positive route limit."));
        }

        try
        {
            return ValueTask.FromResult(Read(maxRoutes, cancellationToken));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return ValueTask.FromResult<Result<RouteSurveySnapshot>>(new UnavailableError("Route observation is unavailable."));
        }
    }

    private Result<RouteSurveySnapshot> Read(int maxRoutes, CancellationToken cancellationToken)
    {
        // SECURITY INVARIANT: fixed CTL_NET, PF_ROUTE, NET_RT_DUMP query. No new data, even on retry.
        ReadOnlySpan<int> mib = [4, 17, 0, 0, 1, 0];
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            nuint length = 0;
            if (Sysctl(mib, 6, [], ref length, 0, 0) != 0)
            {
                if (Marshal.GetLastPInvokeError() == Enomem)
                {
                    continue;
                }

                break;
            }

            if (length is 0 or > MaxBytes)
            {
                break;
            }

            var buffer = GC.AllocateUninitializedArray<byte>((int)length);
            if (Sysctl(mib, 6, buffer, ref length, 0, 0) == 0)
            {
                if (length > (nuint)buffer.Length)
                {
                    break;
                }

                return Parse(buffer.AsSpan(0, (int)length), maxRoutes, clock.GetUtcNow(), cancellationToken);
            }

            if (Marshal.GetLastPInvokeError() != Enomem)
            {
                break;
            }
        }

        return new UnavailableError("Could not read a bounded route table.");
    }

    internal static Result<RouteSurveySnapshot> Parse(ReadOnlySpan<byte> table, int maxRoutes,
        DateTimeOffset observedAtUtc, CancellationToken cancellationToken = default)
    {
        var routes = new List<ObservedRouteDto>();
        var names = new Dictionary<ushort, string>();
        string? primary = null;
        Span<Range> addresses = stackalloc Range[8];
        while (!table.IsEmpty && routes.Count < maxRoutes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var size = table.Length < HeaderSize ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(table);
            if (size < HeaderSize || size > table.Length || table[2] != 5 || table[3] != 4)
            {
                return new UnavailableError("Invalid route message header.");
            }

            var record = table[..size];
            table = table[size..];
            var present = BinaryPrimitives.ReadUInt32LittleEndian(record[12..]);
            if (!WalkAddresses(record, present, addresses))
            {
                return new UnavailableError("Invalid route address chain.");
            }

            var destination = record[addresses[0]];
            if (destination.Length < 2)
            {
                return new UnavailableError("Missing route destination.");
            }

            if (destination[1] is not (Inet or Inet6))
            {
                continue;
            }

            var flags = BinaryPrimitives.ReadInt32LittleEndian(record[8..]);
            var ipv6 = destination[1] == Inet6;
            var address = ReadIp(destination);
            var prefix = (flags & Host) != 0 ? (ipv6 ? 128 : 32)
                : (present & 4) != 0 ? PrefixLength(record[addresses[2]], ipv6) : -1;
            if (address is null || prefix < 0)
            {
                return new UnavailableError("Invalid route destination or mask.");
            }

            var index = BinaryPrimitives.ReadUInt16LittleEndian(record[4..]);
            var gateway = record[addresses[1]];
            var hop = ReadIp(gateway)?.ToString();
            if (gateway.Length >= 8 && gateway[1] == Link)
            {
                var linkIndex = BinaryPrimitives.ReadUInt16LittleEndian(gateway[2..]);
                if (index == 0)
                {
                    index = linkIndex;
                }

                hop = $"link#{linkIndex}";
            }

            if (hop is null && (present & 2) != 0)
            {
                return new UnavailableError("Invalid route gateway.");
            }

            if (!names.TryGetValue(index, out var name))
            {
                var raw = (index == 0 ? null : InterfaceName(index)) ?? LinkName(record[addresses[4]]) ?? LinkName(gateway);
                if (!NetworkInterfaceName.Create(raw).TryGetValue(out var interfaceName))
                {
                    return new UnavailableError("Could not resolve a route interface.");
                }

                name = interfaceName.Value;
                if (index != 0)
                {
                    names[index] = name;
                }
            }

            var isDefault = prefix == 0 && address.Equals(ipv6 ? IPAddress.IPv6Any : IPAddress.Any);
            if (isDefault && (flags & (Up | Reject | Blackhole | Scoped)) == Up)
            {
                primary ??= name;
            }

            routes.Add(new($"{address}/{prefix}", hop ?? "-", name, FormatFlags(flags), isDefault, ipv6));
        }

        return routes.Count == 0
            ? new UnavailableError("No IP routes were observed.")
            : new RouteSurveySnapshot(observedAtUtc, primary, !table.IsEmpty, routes);
    }

    // SECURITY INVARIANT: each sockaddr fits its own record, including Darwin's four-byte padding.
    private static bool WalkAddresses(ReadOnlySpan<byte> record, uint present, Span<Range> addresses)
    {
        if (present > byte.MaxValue)
        {
            return false;
        }

        addresses.Clear();
        var offset = HeaderSize;
        for (var i = 0; i < addresses.Length; i++)
        {
            if ((present & (1 << i)) == 0)
            {
                continue;
            }

            if (offset >= record.Length)
            {
                return false;
            }

            var length = record[offset];
            addresses[i] = offset..(offset + length);
            offset += length == 0 ? 4 : (length + 3) & ~3;
        }

        return offset == record.Length;
    }

    private static IPAddress? ReadIp(ReadOnlySpan<byte> address)
    {
        if (address.Length >= 8 && address[1] == Inet)
        {
            return new IPAddress(address[4..8]);
        }

        if (address.Length < 24 || address[1] != Inet6)
        {
            return null;
        }

        Span<byte> bytes = stackalloc byte[16];
        address[8..24].CopyTo(bytes);
        var scope = address.Length >= 28 ? BinaryPrimitives.ReadUInt32LittleEndian(address[24..]) : 0;
        if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
        {
            // XNU can embed the scope in the second word of a link-local IPv6 address.
            scope = scope == 0 ? BinaryPrimitives.ReadUInt16BigEndian(bytes[2..]) : scope;
            bytes[2..4].Clear();
        }

        return new IPAddress(bytes, scope);
    }

    // XNU omits trailing zero bytes, including the entire sockaddr for a zero mask.
    private static int PrefixLength(ReadOnlySpan<byte> mask, bool ipv6)
    {
        var offset = ipv6 ? 8 : 4;
        var width = ipv6 ? 16 : 4;
        var prefix = 0;
        for (var i = 0; i < width && offset + i < mask.Length; i++)
        {
            var octet = mask[offset + i];
            var bits = BitOperations.PopCount(octet);
            if (octet != (0xff << (8 - bits) & 0xff) || (bits > 0 && prefix != 8 * i))
            {
                return -1;
            }

            prefix += bits;
        }

        return prefix;
    }

    private static string? InterfaceName(ushort index)
    {
        Span<byte> buffer = stackalloc byte[16]; // IF_NAMESIZE
        if (IfIndexToName(index, buffer) == 0)
        {
            return null;
        }

        var length = buffer.IndexOf((byte)0);
        return length > 0 ? Encoding.ASCII.GetString(buffer[..length]) : null;
    }

    private static string? LinkName(ReadOnlySpan<byte> address) =>
        address.Length >= 8 && address[1] == Link && address[5] is > 0 and < 16 &&
        8 + address[5] + address[6] + address[7] <= address.Length
            ? Encoding.ASCII.GetString(address.Slice(8, address[5]))
            : null;

    private static string FormatFlags(int flags)
    {
        // Include RTF_BLACKHOLE (0x1000 -> 'B') alongside RTF_REJECT ('R') so leak audit excludes blackhole routes.
        ReadOnlySpan<int> masks = [Up, 2, Host, 0x800, 0x10000, 0x20000, 0x400, Reject, 0x1000, Scoped];
        const string letters = "UGHScWLRBI";
        Span<char> text = stackalloc char[letters.Length];
        var count = 0;
        for (var i = 0; i < masks.Length; i++)
        {
            if ((flags & masks[i]) != 0)
            {
                text[count++] = letters[i];
            }
        }

        return new string(text[..count]);
    }

    [LibraryImport("/usr/lib/libSystem.B.dylib", EntryPoint = "sysctl", SetLastError = true)]
    private static partial int Sysctl(ReadOnlySpan<int> name, uint count, Span<byte> result, ref nuint size,
        nint newValue, nuint newLength);

    [LibraryImport("/usr/lib/libSystem.B.dylib", EntryPoint = "if_indextoname")]
    private static partial nint IfIndexToName(uint index, Span<byte> name);
}
