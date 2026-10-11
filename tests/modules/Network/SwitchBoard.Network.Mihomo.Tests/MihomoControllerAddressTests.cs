namespace SwitchBoard.Network.Mihomo.Tests;

public sealed class MihomoControllerAddressTests
{
    [Theory]
    [InlineData("http://127.0.0.1:9090", "http://127.0.0.1:9090/")]
    [InlineData("http://localhost:9090", "http://localhost:9090/")]
    [InlineData("http://[::1]:9090", "http://[::1]:9090/")]
    [InlineData("http://127.0.0.1:9090/", "http://127.0.0.1:9090/")]
    public void A_loopback_http_address_is_accepted(string value, string expectedBase)
    {
        Assert.True(MihomoControllerAddress.TryParse(value, out var address, out _));
        Assert.Equal(new Uri(expectedBase), address.BaseAddress);
        Assert.Null(address.UnixSocketPath);
    }

    [Theory]
    [InlineData("unix:/Library/Application Support/SwitchBoard/run/mihomo.sock", "/Library/Application Support/SwitchBoard/run/mihomo.sock")]
    [InlineData("unix:///var/run/mihomo.sock", "/var/run/mihomo.sock")]
    public void An_absolute_unix_socket_path_is_accepted(string value, string expectedPath)
    {
        Assert.True(MihomoControllerAddress.TryParse(value, out var address, out _));
        Assert.Equal(expectedPath, address.UnixSocketPath);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("127.0.0.1:9090")]
    [InlineData("https://127.0.0.1:9090")]
    [InlineData("http://192.168.1.10:9090")]
    [InlineData("http://10.0.0.1:9090")]
    [InlineData("http://0.0.0.0:9090")]
    [InlineData("http://example.com:9090")]
    [InlineData("http://127.0.0.1.example.com:9090")]
    [InlineData("http://localhost.example.com:9090")]
    [InlineData("http://user:secret@127.0.0.1:9090")]
    [InlineData("http://127.0.0.1:9090/proxy")]
    [InlineData("http://127.0.0.1:9090/?redirect=1")]
    [InlineData("unix:relative/mihomo.sock")]
    [InlineData("unix:")]
    [InlineData("file:///var/run/mihomo.sock")]
    public void Anything_that_is_not_a_local_controller_is_refused(string? value)
    {
        Assert.False(MihomoControllerAddress.TryParse(value, out var address, out var error));
        Assert.Null(address);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }
}
