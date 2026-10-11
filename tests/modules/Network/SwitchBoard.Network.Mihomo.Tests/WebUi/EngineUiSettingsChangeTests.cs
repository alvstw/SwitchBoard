using System.Text;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Mihomo.WebUi;

namespace SwitchBoard.Network.Mihomo.Tests.WebUi;

/// <summary>
/// The one change to the engine's running settings that the gateway relays. The same call of the engine's
/// controller opens listeners and takes the tunnel away, so what is let through is decided byte by byte.
/// </summary>
public sealed class EngineUiSettingsChangeTests
{
    private static byte[] Bytes(string body) => Encoding.UTF8.GetBytes(body);

    private static bool IsRelayed(string body) => EngineUiSettingsChange.Create(Bytes(body)).IsSuccess;

    [Theory]
    [InlineData("""{"mode":"rule"}""")]
    [InlineData("""{"mode":"global"}""")]
    [InlineData("""{"mode":"direct"}""")]
    [InlineData("""{"mode":"Rule"}""")]
    [InlineData("""{"mode":"Global"}""")]
    [InlineData("""{"mode":"DIRECT"}""")]
    [InlineData("""{ "mode" : "rule" }""")]
    [InlineData("{\n  \"mode\": \"global\"\n}\n")]
    public void The_routing_mode_alone_is_relayed_under_any_of_the_engines_three_names(string body)
    {
        var change = EngineUiSettingsChange.Create(Bytes(body));

        Assert.True(change.IsSuccess);
        Assert.Equal(Bytes(body).Length, change.Value.Length);
    }

    // SECURITY INVARIANT: no setting but the routing mode is relayed. Each of these is a setting the same call
    // takes; the first group opens the engine to the network or takes its tunnel away.
    [Theory]
    [InlineData("""{"allow-lan":true}""")]
    [InlineData("""{"bind-address":"*"}""")]
    [InlineData("""{"interface-name":"en0"}""")]
    [InlineData("""{"tun":{"enable":false}}""")]
    [InlineData("""{"mixed-port":7890}""")]
    [InlineData("""{"port":8080}""")]
    [InlineData("""{"socks-port":1080}""")]
    [InlineData("""{"redir-port":7892}""")]
    [InlineData("""{"tproxy-port":7893}""")]
    [InlineData("""{"lan-allowed-ips":["0.0.0.0/0"]}""")]
    [InlineData("""{"lan-disallowed-ips":[]}""")]
    [InlineData("""{"tuic-server":{"enable":true}}""")]
    [InlineData("""{"ss-config":"ss://x"}""")]
    [InlineData("""{"vmess-config":"vmess://x"}""")]
    [InlineData("""{"log-level":"debug"}""")]
    [InlineData("""{"ipv6":true}""")]
    [InlineData("""{"sniffing":false}""")]
    [InlineData("""{"tcp-concurrent":true}""")]
    [InlineData("""{"find-process-mode":"off"}""")]
    [InlineData("""{"profile":{"store-selected":false}}""")]
    public void No_other_setting_is_relayed(string body)
    {
        Assert.False(IsRelayed(body));
    }

    // SECURITY INVARIANT: the mode does not carry another setting through with it, before it or after it.
    [Theory]
    [InlineData("""{"mode":"rule","allow-lan":true}""")]
    [InlineData("""{"allow-lan":true,"mode":"rule"}""")]
    [InlineData("""{"mode":"rule","tun":{"enable":false}}""")]
    [InlineData("""{"mode":"rule","mode":"rule"}""")]
    [InlineData("""{"mode":"rule","mode":"direct"}""")]
    [InlineData("""{"mode":"rule","Mode":"direct"}""")]
    [InlineData("""{"mode":"rule","":""}""")]
    public void The_mode_with_any_other_member_or_named_twice_is_refused(string body)
    {
        Assert.False(IsRelayed(body));
    }

    // The engine reads a member's name without regard to case, so a name in another case is another way to say
    // the same setting. The gateway relays one spelling, the one it checks.
    [Theory]
    [InlineData("""{"Mode":"rule"}""")]
    [InlineData("""{"MODE":"rule"}""")]
    [InlineData("""{"mode ":"rule"}""")]
    [InlineData("""{"Allow-Lan":true}""")]
    [InlineData("""{"ALLOW-LAN":true}""")]
    public void A_members_name_in_any_other_spelling_is_refused(string body)
    {
        Assert.False(IsRelayed(body));
    }

    [Theory]
    [InlineData("""{"mode":"script"}""")]
    [InlineData("""{"mode":"Unknown"}""")]
    [InlineData("""{"mode":""}""")]
    [InlineData("""{"mode":" rule"}""")]
    [InlineData("""{"mode":"rule "}""")]
    [InlineData("""{"mode":"rules"}""")]
    [InlineData("""{"mode":null}""")]
    [InlineData("""{"mode":0}""")]
    [InlineData("""{"mode":true}""")]
    [InlineData("""{"mode":["rule"]}""")]
    [InlineData("""{"mode":{"mode":"rule"}}""")]
    public void A_mode_that_is_not_one_of_the_engines_names_is_refused(string body)
    {
        Assert.False(IsRelayed(body));
    }

    // What is relayed says "mode" and a mode name in plain letters, to any reader. An escape, or a letter that
    // only becomes one of the engine's when its case is folded, is another way of writing it, and is refused.
    [Theory]
    [InlineData("{\"mod\\u0065\":\"rule\"}")]
    [InlineData("{\"mode\":\"r\\u0075le\"}")]
    [InlineData("{\"mode\":\"rule\\u0000\"}")]
    [InlineData("{\"mode\":\"d\u0131rect\"}")]
    [InlineData("{\"mode\":\"D\u0130RECT\"}")]
    [InlineData("{\"mode\":\"\uFF52\uFF55\uFF4C\uFF45\"}")]
    public void A_name_or_a_mode_written_any_other_way_than_in_plain_letters_is_refused(string body)
    {
        Assert.False(IsRelayed(body));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("null")]
    [InlineData("true")]
    [InlineData("\"rule\"")]
    [InlineData("""["mode","rule"]""")]
    [InlineData("""[{"mode":"rule"}]""")]
    [InlineData("{}")]
    [InlineData("{")]
    [InlineData("{\"mode\":\"rule")]
    [InlineData("""{"mode":"rule",}""")]
    [InlineData("""{"mode":"rule"} {"allow-lan":true}""")]
    [InlineData("""{"mode":"rule"}{"allow-lan":true}""")]
    [InlineData("""{"mode":"rule"}x""")]
    [InlineData("""{"mode":"rule"}/* and */""")]
    [InlineData("""/* first */{"mode":"rule"}""")]
    [InlineData("""{'mode':'rule'}""")]
    [InlineData("""{mode:"rule"}""")]
    [InlineData("mode=rule")]
    [InlineData("mode: rule")]
    public void What_is_not_one_json_object_and_nothing_after_it_is_refused(string body)
    {
        Assert.False(IsRelayed(body));
    }

    [Fact]
    public void Bytes_that_are_not_text_are_refused()
    {
        byte[] withByteOrderMark = [0xEF, 0xBB, 0xBF, .. Bytes("""{"mode":"rule"}""")];
        byte[] notUtf8 = [.. Bytes("""{"mode":"ru"""), 0xFF, 0xFE, .. Bytes("""le"}""")];
        byte[] utf16 = Encoding.Unicode.GetBytes("""{"mode":"rule"}""");

        Assert.True(EngineUiSettingsChange.Create(withByteOrderMark).IsFailure);
        Assert.True(EngineUiSettingsChange.Create(notUtf8).IsFailure);
        Assert.True(EngineUiSettingsChange.Create(utf16).IsFailure);
    }

    [Fact]
    public void A_body_over_the_bound_is_refused_whatever_it_says()
    {
        var atTheBound = """{"mode":"rule"}""" + new string(' ', EngineUiSettingsChange.MaxBodyBytes - 15);
        var overIt = atTheBound + " ";

        Assert.Equal(128, EngineUiSettingsChange.MaxBodyBytes);
        Assert.Equal(EngineUiSettingsChange.MaxBodyBytes, Bytes(atTheBound).Length);
        Assert.True(IsRelayed(atTheBound));
        Assert.False(IsRelayed(overIt));
    }

    // SECURITY INVARIANT: the bytes relayed are the bytes that were checked.
    [Fact]
    public async Task What_is_sent_on_is_byte_for_byte_what_was_checked()
    {
        var sent = Bytes("{\n\t\"mode\" :\t\"Global\" }\r\n");
        using var body = new MemoryStream(sent);

        var change = await EngineUiSettingsChange.ReadAsync(body, sent.Length, CancellationToken.None);

        Assert.True(change.IsSuccess);
        using var relayed = new MemoryStream();
        await using (var opened = change.Value.OpenBody())
        {
            Assert.False(opened.CanWrite);
            await opened.CopyToAsync(relayed);
        }

        Assert.Equal(sent, relayed.ToArray());
        Assert.Equal(sent.Length, change.Value.Length);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData(129L)]
    [InlineData(1_048_576L)]
    [InlineData(long.MaxValue)]
    public async Task A_body_that_does_not_state_a_length_within_the_bound_is_refused_and_not_read(long? declared)
    {
        using var body = new CountingStream(Bytes("""{"mode":"rule"}"""));

        var change = await EngineUiSettingsChange.ReadAsync(body, declared, CancellationToken.None);

        Assert.True(change.IsFailure);
        Assert.Equal(0, body.BytesRead);
    }

    [Fact]
    public async Task No_more_is_read_than_the_length_that_was_stated()
    {
        using var body = new CountingStream(Bytes("""{"mode":"rule"},"allow-lan":true}"""));

        var change = await EngineUiSettingsChange.ReadAsync(body, 15, CancellationToken.None);

        Assert.True(change.IsSuccess);
        Assert.Equal(15, body.BytesRead);
        Assert.Equal(15, change.Value.Length);
    }

    [Fact]
    public async Task A_body_that_ends_early_or_cannot_be_read_is_refused()
    {
        using var short_ = new MemoryStream(Bytes("""{"mode":"ru"""));
        using var broken = new BrokenStream();

        Assert.True((await EngineUiSettingsChange.ReadAsync(short_, 15, CancellationToken.None)).IsFailure);
        Assert.True((await EngineUiSettingsChange.ReadAsync(broken, 15, CancellationToken.None)).IsFailure);
    }

    // The gate's names are the engine's own: each is one the adapter that reads the engine's mode knows too.
    [Fact]
    public void The_mode_names_that_are_relayed_are_the_three_the_engine_has()
    {
        Assert.Equal(["rule", "global", "direct"], EngineUiSettingsChange.ModeNames);
        Assert.Equal(
            [RoutingMode.Rule, RoutingMode.Global, RoutingMode.Direct],
            EngineUiSettingsChange.ModeNames.Select(MihomoTranslator.ToRoutingMode));
    }

    private sealed class CountingStream(byte[] content) : MemoryStream(content)
    {
        public int BytesRead { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await base.ReadAsync(buffer, cancellationToken);
            BytesRead += read;
            return read;
        }
    }

    private sealed class BrokenStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("The connection was reset."));
    }
}
