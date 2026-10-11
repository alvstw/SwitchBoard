using SwitchBoard.Installer.Engine;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// SwitchBoard takes ownership of how the engine's controller is reachable, and of nothing else in the owner's
/// working configuration.
/// </summary>
public sealed class ControllerLockdownTests
{
    internal const string Configuration = """
        mixed-port: 7890
        allow-lan: true
        mode: rule
        # RESTful API
        external-controller: 127.0.0.1:9090   # for the dashboard
        secret: "old-secret"
        external-ui: ui
        external-ui-url: "https://example.test/ui.zip"
        external-controller-cors:
          allow-origins:
            - "*"

          allow-private-network: true
        # a comment in the first column
        tun:
          enable: true
          stack: gvisor
        proxies:
          - name: "node-a"
            type: wireguard
            secret: nested-value-must-stay
            external-controller: not-a-top-level-setting
        proxy-groups:
          - name: Exit
            type: select
            proxies: [node-a, DIRECT]
        rules:
          - MATCH,Exit

        """;

    /// <summary>Undoes the lockdown textually; whatever is left must be the original, byte for byte.</summary>
    private static string Reopen(string closed) => closed.Replace(ControllerLockdown.Marker, string.Empty, StringComparison.Ordinal);

    [Fact]
    public void Every_controller_setting_is_switched_off_and_nothing_else_changes()
    {
        var result = ControllerLockdown.Apply(Configuration);

        Assert.Equal(
            [
                "external-controller: 127.0.0.1:9090   # for the dashboard",
                "secret: \"old-secret\"",
                "external-ui-url: \"https://example.test/ui.zip\"",
                "external-controller-cors:",
                "  allow-origins:",
                "    - \"*\"",
                "  allow-private-network: true",
            ],
            result.ClosedLines);
        Assert.Equal(Configuration, Reopen(result.Text));
        Assert.Equal(Configuration.Split('\n').Length, result.Text.Split('\n').Length);
    }

    [Fact]
    public void What_the_controller_used_to_be_is_reported()
    {
        var result = ControllerLockdown.Apply(Configuration);

        Assert.Equal("127.0.0.1:9090", result.TcpController);
        Assert.Equal("old-secret", result.Secret);
        Assert.Equal("ui", result.UiDirectory);
    }

    [Fact]
    public void The_engine_ui_directory_and_everything_nested_are_left_alone()
    {
        var text = ControllerLockdown.Apply(Configuration).Text;

        Assert.Contains("\nexternal-ui: ui\n", text, StringComparison.Ordinal);
        Assert.Contains("\n    secret: nested-value-must-stay\n", text, StringComparison.Ordinal);
        Assert.Contains("\n    external-controller: not-a-top-level-setting\n", text, StringComparison.Ordinal);
        Assert.Contains("\n# RESTful API\n", text, StringComparison.Ordinal);
        Assert.Contains("\ntun:\n  enable: true\n", text, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: after the lockdown the configuration opens no controller of its own.
    [Fact]
    public void A_closed_configuration_opens_no_controller_and_closing_it_again_changes_nothing()
    {
        var once = ControllerLockdown.Apply(Configuration);
        var twice = ControllerLockdown.Apply(once.Text);

        Assert.True(ControllerLockdown.OpensController(Configuration));
        Assert.False(ControllerLockdown.OpensController(once.Text));
        Assert.Equal(once.Text, twice.Text);
        Assert.Empty(twice.ClosedLines);
        Assert.Null(twice.TcpController);
    }

    [Fact]
    public void Windows_line_endings_survive_untouched()
    {
        var windows = Configuration.Replace("\n", "\r\n", StringComparison.Ordinal);

        var result = ControllerLockdown.Apply(windows);

        Assert.Equal(windows, Reopen(result.Text));
        Assert.False(ControllerLockdown.OpensController(result.Text));
        Assert.Equal("127.0.0.1:9090", result.TcpController);
    }

    [Theory]
    [InlineData("external-controller: 0.0.0.0:9090", "0.0.0.0:9090")]
    [InlineData("external-controller: ':9090'", ":9090")]
    [InlineData("\"external-controller\": \"127.0.0.1:9097\"", "127.0.0.1:9097")]
    [InlineData("external-controller:    127.0.0.1:9090", "127.0.0.1:9090")]
    public void The_old_address_is_read_however_it_was_written(string line, string expected)
    {
        var result = ControllerLockdown.Apply($"mode: rule\n{line}\nmixed-port: 7890\n");

        Assert.Equal(expected, result.TcpController);
        Assert.Equal([line], result.ClosedLines);
    }

    [Theory]
    [InlineData("external-controller-tls: 127.0.0.1:9443")]
    [InlineData("external-controller-unix: mihomo.sock")]
    [InlineData("external-controller-pipe: \\\\.\\pipe\\mihomo")]
    [InlineData("external-doh-server: /dns-query")]
    public void Every_other_way_in_is_closed_too(string line)
    {
        var result = ControllerLockdown.Apply($"mode: rule\n{line}\n");

        Assert.Equal([line], result.ClosedLines);
        Assert.False(ControllerLockdown.OpensController(result.Text));
    }

    [Fact]
    public void A_configuration_without_controller_settings_is_returned_exactly_as_it_was()
    {
        const string plain = "mixed-port: 7890\nmode: rule\ntun:\n  enable: true\n";

        var result = ControllerLockdown.Apply(plain);

        Assert.Equal(plain, result.Text);
        Assert.Empty(result.ClosedLines);
        Assert.Null(result.TcpController);
        Assert.Null(result.Secret);
    }

    // Shapes in which a controller setting could exist without appearing as a plain line. Guessing here could
    // leave a controller open, so the file is refused.
    [Theory]
    [InlineData("{ mixed-port: 7890, external-controller: '127.0.0.1:9090' }\n")]
    [InlineData("base: &base\n  mode: rule\n<<: *base\n")]
    [InlineData("mode: rule\n---\nexternal-controller: 127.0.0.1:9090\n")]
    [InlineData("? external-controller\n: 127.0.0.1:9090\n")]
    [InlineData("mode: rule\nnot a setting at all\n")]
    [InlineData("!!map\nmode: rule\n")]
    public void A_configuration_that_cannot_be_handled_line_by_line_is_refused(string configuration)
    {
        Assert.Throws<ControllerLockdownException>(() => ControllerLockdown.Apply(configuration));
    }
}
