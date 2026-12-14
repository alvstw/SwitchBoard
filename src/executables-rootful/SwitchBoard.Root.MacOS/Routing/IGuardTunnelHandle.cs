namespace SwitchBoard.Root.MacOS.Routing;

public interface IGuardTunnelHandle : IDisposable
{
    string InterfaceName { get; }
    uint InterfaceIndex { get; }
    long DroppedPacketCount { get; }
    bool IsDraining { get; }

    void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes);

    void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
        IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
        ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0);

    bool VerifyEngineSplitRoutes();

    void RemoveEngineSplitRoutes();
}
