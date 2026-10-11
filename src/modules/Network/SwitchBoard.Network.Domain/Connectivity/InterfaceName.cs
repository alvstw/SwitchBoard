using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The name of an interface of this Mac, as macOS names one: a driver and a number, as in en0. What macOS says
/// and what the engine says of its tunnel's device are both input, and become this or nothing.
/// </summary>
public sealed record InterfaceName
{
    private static readonly char[] Digits = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

    // The drivers a Mac makes a tunnel with. The whole driver is compared and not its beginning, so that no
    // other interface is taken for one by a name that only starts the same.
    private static readonly string[] TunnelDrivers = ["utun", "ipsec", "ppp", "gif", "stf", "tun", "tap"];

    private InterfaceName(string value) => Value = value;

    public string Value { get; }

    /// <summary>Its driver: the name without the number at its end. bridge100 is of bridge.</summary>
    public string Driver => Value.TrimEnd(Digits);

    /// <summary>Whether it is this Mac's own loopback, which leads nowhere outside it.</summary>
    public bool IsLoopback => string.Equals(Driver, "lo", StringComparison.Ordinal);

    /// <summary>
    /// Whether it is a tunnel, by its driver. Only something installed on this Mac with an administrator's
    /// rights makes one; no network this Mac joins can. What is not known to be a tunnel counts as a link.
    /// </summary>
    public bool IsTunnel => TunnelDrivers.Contains(Driver, StringComparer.Ordinal);

    public static Result<InterfaceName, Error> Create(string? value) =>
        TryCreate(value, out var name)
            ? name
            : new InvalidValueError($"The name of an interface is 1 to {RouteConsts.MaxInterfaceNameLength.ToString(CultureInfo.InvariantCulture)} letters, digits, points, dashes, and underscores, and begins with a letter.");

    /// <summary>
    /// The one place a name is held to what a name is: short, plain ASCII, beginning with a letter. Nothing
    /// that could break a line or be taken for something else ever becomes one.
    /// </summary>
    public static bool TryCreate(string? value, [NotNullWhen(true)] out InterfaceName? name)
    {
        name = null;
        if (value is null || value.Length is < 1 or > RouteConsts.MaxInterfaceNameLength || !char.IsAsciiLetter(value[0]))
        {
            return false;
        }

        foreach (var character in value)
        {
            if (!char.IsAsciiLetterOrDigit(character) && character is not ('.' or '-' or '_'))
            {
                return false;
            }
        }

        name = new InterfaceName(value);
        return true;
    }

    public override string ToString() => Value;
}
