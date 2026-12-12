using System.Globalization;
using System.Text.Json;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Root.Anchors;

namespace SwitchBoard.Cli.Tests;

public sealed class CliLiveIntegrationTests
{
    [Fact]
    public async Task RootStatusAndEmergencyUnsealStillWorkAfterTheDaemonStops()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var online = (await sandbox.RunAsync("status", "--json")).Json();
        Assert.True(online.GetProperty("supervisorReachable").GetBoolean());
        await sandbox.StopDaemonAsync();

        var offline = await sandbox.RunAsync("status");
        Assert.Equal(1, offline.ExitCode);
        Assert.Contains("daemon is not reachable", offline.Error);
        var status = (await sandbox.RunAsync("root", "status")).Json();
        Assert.Equal((int)EnginePhase.Stopped, status.GetProperty("enginePhase").GetInt32());
        Assert.Equal(0, status.GetProperty("activeRevision").GetInt64());

        var before = sandbox.Restores;
        Assert.Equal("OK\n", (await sandbox.RunAsync("unseal")).Success());
        Assert.Equal(before + 1, sandbox.Restores);
    }

    [Fact]
    public async Task TokenIssueListAndRevokeRoundTripWithoutRedisclosingTheSecret()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var issued = (await sandbox.RunAsync("platform", "token", "issue", "ops", "--permission", "Operate")).Success();
        var lines = issued.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.True(Guid.TryParseExact(lines[0].Split(' ')[0], "D", out var id));
        Assert.True(lines[1] is ['s', 'b', '_', _, ..]);
        Assert.Equal("Store it now: it is not shown again.", lines[2]);

        var token = await ReadOnlyTokenAsync();
        Assert.Equal("ops", token.GetProperty("label").GetString());
        Assert.Equal("Operate", token.GetProperty("permission").GetString());
        Assert.Equal(JsonValueKind.Null, token.GetProperty("revokedAtUtc").ValueKind);
        var revoke = await sandbox.RunAsync("platform", "token", "revoke", id.ToString("D"));
        Assert.Equal("OK\n", revoke.Success());
        var revoked = await ReadOnlyTokenAsync();
        Assert.Equal(revoked.GetProperty("createdAtUtc").GetDateTimeOffset(), revoked.GetProperty("revokedAtUtc").GetDateTimeOffset());

        async Task<JsonElement> ReadOnlyTokenAsync()
        {
            var list = await sandbox.RunAsync("platform", "token", "list", "--json");
            Assert.False(list.Output.Contains(lines[1], StringComparison.Ordinal));
            var item = Assert.Single(list.Json().EnumerateArray());
            Assert.Equal(id, item.GetProperty("id").GetGuid());
            Assert.False(item.TryGetProperty("plaintextSecret", out _));
            return item;
        }
    }

    [Fact]
    public async Task UiPrintsAFragmentOnlyLoginUrlForTheBoundHttpsPort()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var port = sandbox.HttpsPort.ToString(CultureInfo.InvariantCulture);
        var output = (await sandbox.RunAsync("ui", "--no-open", "--port", port)).Success();
        Assert.Matches($@"\Ahttps://switchboard\.localhost:{port}/#nonce=[A-Za-z0-9_-]+\n\z", output);
    }

    [Fact]
    public async Task ApprovalPinsThePreparedBaselineOnRootAndShowReconcilesIt()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var scan = (await sandbox.RunAsync("machine", "tampering", "scan")).Json();
        var seen = scan.GetProperty("observedInventoryDigest").GetString();
        Assert.Matches("^[0-9a-f]{64}$", seen);
        Assert.Equal("NoBaseline", scan.GetProperty("anchorStatus").GetString());
        Assert.False(File.Exists(sandbox.Layout.BaselineDigestPath));

        var approval = (await sandbox.RunAsync("machine", "tampering", "approve", "--seen-digest", seen!, "--json")).Json();
        Assert.Equal(seen, approval.GetProperty("observedInventoryDigest").GetString());
        Assert.Equal(1, approval.GetProperty("approvedSetCount").GetInt32());
        var digest = approval.GetProperty("computedAnchorDigest").GetString();
        Assert.Matches("^[0-9a-f]{64}$", digest);
        var anchor = new BaselineDigestAnchorStore(sandbox.Layout, new(sandbox.Layout.RootPrefix)).Read();
        Assert.NotNull(anchor);
        Assert.Equal(digest, anchor.DigestSha256Hex);

        var show = (await sandbox.RunAsync("machine", "tampering", "show", "--json")).Json();
        Assert.Equal("Matched", show.GetProperty("anchorStatus").GetString());
        Assert.Equal(digest, show.GetProperty("baselineAnchorDigest").GetString());
        Assert.Equal(digest, show.GetProperty("rootPinnedDigest").GetString());
    }

    [Fact]
    public async Task ImportCountsCredentialsAndStripsManagedFieldsWithoutPrintingTheirValues()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var file = Path.Combine(sandbox.Layout.RootPrefix, "synthetic.yaml");
        File.WriteAllText(file, """
            external-controller: 127.0.0.1:9090
            secret: fixture-controller-secret
            proxies:
              - name: Example
                type: trojan
                server: proxy.example.test
                port: 443
                password: fixture-proxy-password
            rules:
              - MATCH,Example
            """);
        var result = await sandbox.RunAsync("network", "config", "import", file, "--json");
        Assert.DoesNotContain("fixture-controller-secret", result.Output);
        Assert.DoesNotContain("fixture-proxy-password", result.Output);
        var preview = result.Json();
        Assert.True(preview.GetProperty("valid").GetBoolean());
        Assert.Equal(1, preview.GetProperty("extractedSecretCount").GetInt32());
        var stripped = preview.GetProperty("strippedManagedKeys").EnumerateArray().Select(item => item.GetString()).ToArray();
        Assert.Contains("external-controller", stripped);
        Assert.Contains("secret", stripped);
        Assert.Empty(preview.GetProperty("errors").EnumerateArray());
    }

    [Fact]
    public async Task UpdateInspectionUsesLocalDefaultsAndProviderStatusStartsEmpty()
    {
        await using var sandbox = await CliSandbox.StartAsync();
        var status = (await sandbox.RunAsync("platform", "update", "status", "--json")).Json();
        Assert.Equal("Stable", status.GetProperty("channel").GetString());
        Assert.Equal("DownloadAndNotify", status.GetProperty("mode").GetString());
        Assert.Equal(JsonValueKind.Null, status.GetProperty("feedBaseUrl").ValueKind);

        var check = (await sandbox.RunAsync("platform", "update", "check", "--json")).Json();
        Assert.Equal("No release feed URL is configured.", check.GetProperty("lastError").GetString());
        Assert.False(check.GetProperty("updateEligible").GetBoolean());
        Assert.False(check.GetProperty("signatureVerified").GetBoolean());
        Assert.Equal(new TestClock().GetUtcNow(), check.GetProperty("lastCheckedAtUtc").GetDateTimeOffset());

        var providers = (await sandbox.RunAsync("network", "providers", "status", "--json")).Json();
        Assert.Empty(providers.GetProperty("proxyProviders").EnumerateArray());
        Assert.Empty(providers.GetProperty("ruleProviders").EnumerateArray());
    }
}
