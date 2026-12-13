namespace SwitchBoard.Root.MacOS.Routing;

public interface IGuardTunnelHandle : IDisposable
{
    string InterfaceName { get; }
    uint InterfaceIndex { get; }
    long DroppedPacketCount { get; }
    bool IsDraining { get; }

    void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
        IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway);

    bool VerifyEngineSplitRoutes();

    void RemoveEngineSplitRoutes();
}
