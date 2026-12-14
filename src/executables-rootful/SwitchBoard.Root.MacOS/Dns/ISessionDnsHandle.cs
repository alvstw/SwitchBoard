namespace SwitchBoard.Root.MacOS.Dns;

public interface ISessionDnsHandle : IDisposable
{
    string Key { get; }

    void UpdateTarget(string dnsTargetIpv4);
}
