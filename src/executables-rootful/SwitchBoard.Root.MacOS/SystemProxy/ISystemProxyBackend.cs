namespace SwitchBoard.Root.MacOS.SystemProxy;

public interface ISystemProxyBackend
{
    void Lock();
    IReadOnlyList<ProxyService> ListServices();

    /// <summary>Null means an absent Proxies dictionary. An unavailable service raises IOException.</summary>
    ProxySettings? ReadProxySettings(ProxyService service);

    void WriteProxySettings(ProxyService service, ProxySettings? settings);
    void CommitAndApply();
    void Unlock();
}
