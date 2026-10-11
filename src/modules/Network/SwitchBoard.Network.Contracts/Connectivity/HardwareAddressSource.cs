namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>Where the hardware address of the primary link's gateway was read, which says what it is worth.</summary>
public enum HardwareAddressSource
{
    /// <summary>
    /// The kernel's own neighbour entry for the gateway: the hardware address this Mac sends to now. It is the
    /// one that is used whenever the kernel tells it.
    /// </summary>
    KernelNeighbourEntry = 1,

    /// <summary>
    /// The system's configuration: the hardware address the system itself resolved for the router when it
    /// configured the link. It is read where the kernel hands no usable neighbour entry over. It shows a
    /// gateway that is another machine than when the network was first seen, and it may not move when only
    /// this Mac's neighbour cache is deceived.
    /// </summary>
    SystemConfiguration = 2,
}
