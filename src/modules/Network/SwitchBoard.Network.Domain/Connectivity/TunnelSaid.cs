namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What the engine says of its tunnel, as far as the routes are compared with it: that it could not be asked,
/// that the tunnel is off, or that it is on, by which device.
/// </summary>
public sealed record TunnelSaid
{
    private TunnelSaid(bool asked, bool on, InterfaceName? device)
    {
        WasAsked = asked;
        IsOn = on;
        Device = device;
    }

    /// <summary>The engine could not be asked. Whether its tunnel is on is then not known, and is not guessed.</summary>
    public static TunnelSaid NotSaid { get; } = new(asked: false, on: false, device: null);

    /// <summary>The engine says its tunnel is off.</summary>
    public static TunnelSaid Off { get; } = new(asked: true, on: false, device: null);

    /// <summary>Whether the engine answered at all.</summary>
    public bool WasAsked { get; }

    /// <summary>Whether the engine says its tunnel is on.</summary>
    public bool IsOn { get; }

    /// <summary>The tunnel's device. Null unless the tunnel is on and the engine named a device that is an interface's name.</summary>
    public InterfaceName? Device { get; }

    /// <summary>The engine says its tunnel is on, by this device.</summary>
    public static TunnelSaid On(InterfaceName device)
    {
        ArgumentNullException.ThrowIfNull(device);
        return new TunnelSaid(asked: true, on: true, device);
    }

    /// <summary>
    /// What the engine's own words come to. What it names as its device is input: text that is no interface's
    /// name leaves the tunnel on and without a device, which no route is then compared with.
    /// </summary>
    public static TunnelSaid From(bool enabled, string? device)
    {
        if (!enabled)
        {
            return Off;
        }

        return InterfaceName.TryCreate(device, out var name) ? On(name) : new TunnelSaid(asked: true, on: true, device: null);
    }
}
