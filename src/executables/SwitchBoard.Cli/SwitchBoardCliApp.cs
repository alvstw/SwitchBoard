using System.Net.Sockets;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Release;
using SwitchBoard.Transport;

namespace SwitchBoard.Cli;

public sealed class SwitchBoardCliApp(IIpcTransport? transport = null, TimeProvider? clock = null)
{
    private sealed record Refusal(ErrorCode Kind, string Reason) : Error(Kind, $"{Kind}: {Reason}");

    private readonly IIpcTransport _transport = transport ?? new UnixSocketIpcClient();
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly UserKeychainTrustOperations? _caTrust;
    private readonly UpdateDownloader? _updateDownloader;
    private readonly HttpsHealthProbe? _httpsProbe;
    private readonly TextReader? _stdin;
    private readonly Func<string, TextWriter, CancellationToken, Task<int>>? _browserOpener;
    private readonly Func<TextWriter, bool>? _isInteractive;
    private readonly Func<string?, Result<VerifiedInstaller>>? _installerResolver;
    private readonly Func<string?, string, IReadOnlyList<string>, CancellationToken, Task<int>>? _upgradeExecutor;

    internal SwitchBoardCliApp(IIpcTransport? transport, TimeProvider? clock, UserKeychainTrustOperations caTrust)
        : this(transport, clock) => _caTrust = caTrust;

    internal SwitchBoardCliApp(
        IIpcTransport? transport,
        TimeProvider? clock,
        UserKeychainTrustOperations? caTrust,
        UpdateDownloader? updateDownloader = null,
        HttpsHealthProbe? httpsProbe = null,
        TextReader? stdin = null,
        Func<string, TextWriter, CancellationToken, Task<int>>? browserOpener = null,
        Func<TextWriter, bool>? isInteractive = null,
        Func<string?, Result<VerifiedInstaller>>? installerResolver = null,
        Func<string?, string, IReadOnlyList<string>, CancellationToken, Task<int>>? upgradeExecutor = null)
        : this(transport, clock)
    {
        _caTrust = caTrust;
        _updateDownloader = updateDownloader;
        _httpsProbe = httpsProbe;
        _stdin = stdin;
        _browserOpener = browserOpener;
        _isInteractive = isInteractive;
        _installerResolver = installerResolver;
        _upgradeExecutor = upgradeExecutor;
    }

    public async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr, CancellationToken ct = default)
    {
        int Fail(string message, int code = 1)
        {
            stderr.WriteLine(message);
            return code;
        }

        try
        {
            var parsed = CliArguments.Parse(args);
            if (parsed.TryGetError(out var usage)) return Fail(usage.Message, 2);
            var input = parsed.Value;
            if (input.Help is { } help)
            {
                stdout.WriteLine(help);
                return 0;
            }

            ct.ThrowIfCancellationRequested();
            if (input.LocalCommand != LocalCommandKind.None)
            {
                if (input.ValidateLocalOptions().TryGetError(out var localUsage)) return Fail(localUsage.Message, 2);
                return input.LocalCommand switch
                {
                    LocalCommandKind.TrustCa or LocalCommandKind.UntrustCa =>
                        await RunTrustCommandAsync(input, stdout, stderr, ct),
                    LocalCommandKind.Doctor =>
                        await RunDoctorAsync(input, stdout, ct),
                    LocalCommandKind.UpdateDownload =>
                        await RunUpdateDownloadAsync(input, stdout, stderr, ct),
                    LocalCommandKind.Upgrade =>
                        await RunUpgradeAsync(input, stdout, stderr, ct),
                    _ => Fail("Unknown local command.", 2),
                };
            }

            if (input.Kind == IpcCommandKind.MachineTamperingApprove && !input.HasSeenDigest)
            {
                return await RunInteractiveTamperingApproveAsync(input, stdout, stderr, ct);
            }

            var payload = input.Payload(_clock);
            if (payload.TryGetError(out var invalid)) return Fail(invalid.Message, 2);

            if (input.Kind == IpcCommandKind.UiIssueLoginNonce)
            {
                await EnsureUiCaTrustAsync(input, stdout, stderr, ct);
            }

            var response = await SendAsync(input.SandboxRoot, input.Socket, input.Kind, payload.Value, ct);
            if (response.TryGetError(out var failure)) return Fail(failure.Message);

            if (input.Kind == IpcCommandKind.MachineTamperingApprove)
            {
                return await CompleteBaselineApprovalAsync(input, input.SeenDigest, response.Value, stdout, stderr, ct);
            }

            if (input.Kind == IpcCommandKind.ConfigImportApply && input.StartAfterApply)
            {
                return await CompleteImportApplyStartAsync(input, response.Value, stdout, stderr, ct);
            }

            return await CliOutput.WriteAsync(input, response.Value, stdout, stderr, ct, _browserOpener, _isInteractive);
        }
        catch (OperationCanceledException) { return Fail("Cancelled. Check status before retrying."); }
        catch (JsonException) { return Fail("ProtocolViolation: Invalid IPC response payload."); }
        catch (ArgumentException) { return Fail("Invalid argument or file path.", 2); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return Fail("Could not read the input file or write the response.");
        }
    }

    private async Task<int> RunTrustCommandAsync(CliArguments input, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var trust = _caTrust ?? UserKeychainTrustOperations.ForCurrentUser();
        var result = await trust.ApplyAsync(input.TrustAction!, input.SandboxRoot, _clock, ct);
        if (result.TryGetError(out var error))
        {
            stderr.WriteLine(error.Message);
            return 1;
        }

        stdout.WriteLine(CliOutput.TrustResult(result.Value, input.Json));
        return 0;
    }

    private async Task<int> RunDoctorAsync(CliArguments input, TextWriter stdout, CancellationToken ct)
    {
        var trust = _caTrust ?? UserKeychainTrustOperations.ForCurrentUser();
        var runner = new DoctorRunner(SendAsync, trust, _clock, _httpsProbe);
        var report = await runner.RunAsync(input.SandboxRoot, input.Port, ct);
        stdout.WriteLine(CliOutput.DoctorReport(report, input.Json));
        return report.Healthy ? 0 : 1;
    }

    private sealed record UpdateContext(
        ReleaseChannel? RequestedOrSubscribedChannel,
        string FeedBaseUrl,
        ReleaseVersion? InstalledVersion,
        ReleaseChannel? SubscribedChannel,
        UpdateMode ConfiguredMode);

    private async Task<UpdateContext> QueryUpdateContextAsync(CliArguments input, CancellationToken ct)
    {
        ReleaseChannel? channel = input.RequestedChannel;
        var feedBaseUrl = PinnedReleaseTrust.DefaultFeedBaseUrl;
        ReleaseVersion? installedVersion = null;
        ReleaseChannel? subscribedChannel = null;
        var configuredMode = UpdateMode.DownloadAndNotify;

        var statusReply = await SendAsync(input.SandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.UpdateGetStatus, "{}", ct);
        if (statusReply.IsSuccess)
        {
            try
            {
                var status = JsonSerializer.Deserialize(statusReply.Value, CliJsonContext.Default.UpdateStatusDto);
                if (status is not null)
                {
                    if (CliArguments.Named<ReleaseChannel>(status.Channel, out var configuredChannel))
                    {
                        subscribedChannel = configuredChannel;
                        channel ??= configuredChannel;
                    }

                    if (!string.IsNullOrWhiteSpace(status.FeedBaseUrl))
                    {
                        feedBaseUrl = status.FeedBaseUrl;
                    }

                    if (!string.IsNullOrWhiteSpace(status.CurrentVersion) &&
                        ReleaseVersion.Parse(status.CurrentVersion).TryGetValue(out var parsedVersion))
                    {
                        installedVersion = parsedVersion;
                    }

                    if (CliArguments.Named<UpdateMode>(status.Mode, out var parsedMode))
                    {
                        configuredMode = parsedMode;
                    }
                }
            }
            catch (JsonException)
            {
                // Fall back to default feed/channel if daemon update status is unparseable.
            }
        }

        return new UpdateContext(channel, feedBaseUrl, installedVersion, subscribedChannel, configuredMode);
    }

    private async Task<int> RunUpdateDownloadAsync(CliArguments input, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var context = await QueryUpdateContextAsync(input, ct);
        var channel = context.RequestedOrSubscribedChannel ?? ReleaseChannel.Stable;
        var downloader = _updateDownloader ?? UpdateDownloader.ForCurrentUser();
        var result = await downloader.DownloadAsync(channel, context.FeedBaseUrl, input.OutputDirectory, _clock, ct);
        if (result.TryGetError(out var error))
        {
            stderr.WriteLine(error.Message);
            return 1;
        }

        stdout.WriteLine(CliOutput.UpdateDownloadResult(result.Value, input.Json));
        return 0;
    }

    // SECURITY INVARIANT: INV-NO-PRIV-DOWNLOADS, INV-INSTALLER-ISOLATED.
    // Downloads and cryptographically verifies the release archive as the unprivileged user,
    // then hands off only the verified .zip path to the already-installed, root-owned
    // switchboard-installer via /usr/bin/sudo with '--' and a fixed ArgumentList.
    private async Task<int> RunUpgradeAsync(CliArguments input, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var downloader = _updateDownloader ?? UpdateDownloader.ForCurrentUser();
        if (downloader.IsRoot)
        {
            stderr.WriteLine("Run switchboard upgrade as your normal macOS user, not with sudo.");
            return 1;
        }

        VerifiedInstaller? verifiedInstaller = null;
        if (!input.DownloadOnly)
        {
            var resolved = (_installerResolver ?? InstalledInstaller.ResolveAndVerify)(input.SandboxRoot);
            if (resolved.TryGetError(out var installerError))
            {
                stderr.WriteLine(installerError.Message);
                return 1;
            }

            verifiedInstaller = resolved.Value;
        }

        var context = await QueryUpdateContextAsync(input, ct);
        var installedVersion = verifiedInstaller?.Version ?? context.InstalledVersion;
        var channel = context.RequestedOrSubscribedChannel ?? installedVersion?.NaturalChannel ?? ReleaseChannel.Stable;
        UpgradeTarget? upgradeTarget = !input.DownloadOnly && installedVersion is not null
            ? new UpgradeTarget(installedVersion, context.SubscribedChannel, context.ConfiguredMode)
            : null;

        var preparedResult = await downloader.PrepareUpgradeAsync(
            channel, context.FeedBaseUrl, input.OutputDirectory, upgradeTarget, _clock, ct);
        if (preparedResult.TryGetError(out var prepError))
        {
            stderr.WriteLine(prepError.Message);
            return 1;
        }

        if (preparedResult.Value is PreparedUpgrade.UpToDate upToDate)
        {
            stdout.WriteLine(CliOutput.UpgradeUpToDate(upToDate));
            return 0;
        }

        var ready = (PreparedUpgrade.Ready)preparedResult.Value;
        if (input.DownloadOnly)
        {
            stdout.WriteLine(CliOutput.UpdateDownloadResult(ready.Download, input.Json));
            return 0;
        }

        return await ExecuteVerifiedUpgradeAsync(input, verifiedInstaller!, ready, CliDarwinNative.GetEffectiveUid(), stdout, stderr, ct);
    }

    private async Task<int> ExecuteVerifiedUpgradeAsync(
        CliArguments input,
        VerifiedInstaller verifiedInstaller,
        PreparedUpgrade.Ready ready,
        uint expectedUid,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct)
    {
        var download = ready.Download;
        stdout.WriteLine(CliOutput.UpgradeBanner(ready, isSandbox: input.SandboxRoot is not null));
        stdout.Flush();

        var installerArgs = new List<string>(5) { "upgrade", download.FilePath };
        if (input.TrustSystemCa) installerArgs.Add("--trust-system-ca");
        if (input.ResetEngineBinary) installerArgs.Add("--reset-engine-binary");
        if (input.NonInteractive) installerArgs.Add("--non-interactive");

        var executor = _upgradeExecutor ?? InstalledInstaller.RunUpgradeProcessAsync;
        var exitCode = await executor(input.SandboxRoot, verifiedInstaller.Path, installerArgs, ct);
        if (exitCode == 0)
        {
            if (!input.KeepArchive)
            {
                VerifiedArchiveCache.DeleteVerifiedArchiveNoFollow(download.FilePath, ready.Identity, expectedUid);
            }

            return 0;
        }

        var extraFlags = installerArgs.Count > 2 ? " " + string.Join(' ', installerArgs.Skip(2)) : "";
        var statusNote = exitCode > 0 ? $" (exit code {exitCode})" : "";
        stderr.WriteLine($"Upgrade did not complete{statusNote}. The verified archive was kept at:");
        stderr.WriteLine($"  {download.FilePath}");
        stderr.WriteLine("To retry or complete the upgrade from an administrator account, run:");
        stderr.WriteLine($"  {download.UpgradeCommand}{extraFlags}");
        return exitCode > 0 ? exitCode : 1;
    }

    private async Task EnsureUiCaTrustAsync(CliArguments input, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var interactive = _isInteractive?.Invoke(stdout) ?? (ReferenceEquals(stdout, Console.Out) && !Console.IsOutputRedirected);
        if (input.Json || input.NoOpen || input.NoTrust || !interactive)
        {
            return;
        }

        var trust = _caTrust ?? UserKeychainTrustOperations.ForCurrentUser();
        if (trust.IsRoot)
        {
            return;
        }

        var status = await trust.CheckTrustAsync(input.SandboxRoot, _clock, ct);
        if (status.Trusted || !string.Equals(status.Scope, "Untrusted", StringComparison.Ordinal))
        {
            return;
        }

        stderr.WriteLine("SwitchBoard local CA is not trusted yet; running switchboard trust-ca...");
        var applied = await trust.ApplyAsync("trust-ca", input.SandboxRoot, _clock, ct);
        if (applied.TryGetError(out var error))
        {
            stderr.WriteLine($"Warning: {error.Message} (pass --no-trust to skip automatic trust).");
        }
        else
        {
            stderr.WriteLine($"Trusted SwitchBoard local CA for {applied.Value.Host} in {applied.Value.KeychainPath}.");
        }
    }

    private async Task<int> RunInteractiveTamperingApproveAsync(
        CliArguments input, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var interactiveInput = _stdin is not null || (ReferenceEquals(stdout, Console.Out) && !Console.IsInputRedirected);
        if (input.Json || !interactiveInput)
        {
            stderr.WriteLine("Provide --seen-digest with 64 hexadecimal characters.");
            return 2;
        }

        var scanReply = await SendAsync(input.SandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.MachineTamperingScan, "{}", ct);
        if (scanReply.TryGetError(out var scanError))
        {
            stderr.WriteLine(scanError.Message);
            return 1;
        }

        var scan = JsonSerializer.Deserialize(scanReply.Value, CliJsonContext.Default.MachineTamperingDto);
        if (scan is null || scan.ObservedInventoryDigest is not { } seenDigest ||
            !CliArguments.IsDigest(seenDigest) || seenDigest.Any(char.IsAsciiLetterUpper) || scan.Sets.Count == 0)
        {
            stderr.WriteLine("Cannot approve baseline: scan did not produce a valid inventory digest.");
            return 1;
        }

        var unreadable = scan.Sets.Where(static s => s.State == SetState.NotRead).Select(static s => s.Set.ToString()).ToArray();
        if (unreadable.Length > 0)
        {
            stderr.WriteLine($"Cannot approve baseline: unreadable watched set(s): {string.Join(", ", unreadable)}.");
            return 1;
        }

        stdout.WriteLine(CliOutput.TamperingReview(scan));
        stdout.Write("Approve this baseline and pin its digest on Root? [y/N]: ");
        stdout.Flush();

        var answer = (_stdin ?? Console.In).ReadLine()?.Trim();
        if (!string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase))
        {
            stderr.WriteLine("Approval cancelled.");
            return 1;
        }

        var approvalPayload = JsonSerializer.Serialize(new ApprovalRequest(seenDigest), CliJsonContext.Default.ApprovalRequest);
        var prepared = await SendAsync(input.SandboxRoot, IpcSocketKind.DaemonControl,
            IpcCommandKind.MachineTamperingApprove, approvalPayload, ct);
        if (prepared.TryGetError(out var prepError))
        {
            stderr.WriteLine(prepError.Message);
            return 1;
        }

        return await CompleteBaselineApprovalAsync(input, seenDigest, prepared.Value, stdout, stderr, ct);
    }

    private async Task<int> CompleteBaselineApprovalAsync(
        CliArguments input, string? seenDigest, string preparedPayload, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        // SECURITY INVARIANT: INV-ROOT-ANCHORS. The anchor digest is deterministic over the exact
        // inspected inventory content, so Daemon cannot trick the CLI into pinning a forged digest.
        // A prepared baseline is never reported as pinned until Root acknowledges it.
        var json = CliJsonContext.Default;
        var prepared = JsonSerializer.Deserialize(preparedPayload, json.PreparedBaselineApprovalDto);
        if (prepared is null || prepared.BaselineId == Guid.Empty ||
            prepared.ObservedInventoryDigest != seenDigest ||
            prepared.ComputedAnchorDigest != seenDigest ||
            !CliArguments.IsDigest(seenDigest) ||
            seenDigest!.Any(char.IsAsciiLetterUpper))
        {
            stderr.WriteLine("ProtocolViolation: Invalid baseline approval. Run switchboard machine tampering scan.");
            return 1;
        }

        var anchor = JsonSerializer.Serialize(new AnchorRequest(seenDigest), json.AnchorRequest);
        var pinned = await SendAsync(input.SandboxRoot, IpcSocketKind.RootLocal,
            IpcCommandKind.AnchorApproveBaselineDigest, anchor, ct);
        if (pinned.TryGetError(out var pinError))
        {
            stderr.WriteLine($"{pinError.Message}\nPin unconfirmed. Run switchboard machine tampering show.");
            return 1;
        }

        if (JsonSerializer.Deserialize(pinned.Value, json.JsonElement) is not { ValueKind: JsonValueKind.Object } ack ||
            ack.EnumerateObject().Any())
        {
            stderr.WriteLine("ProtocolViolation: Unexpected baseline acknowledgement. Check switchboard machine tampering show.");
            return 1;
        }

        stdout.WriteLine(input.Json ? preparedPayload :
            $"Baseline {prepared.BaselineId:D}\nRoot-pinned anchor {seenDigest}");
        return 0;
    }

    private async Task<int> CompleteImportApplyStartAsync(
        CliArguments input, string applyPayload, TextWriter stdout, TextWriter stderr, CancellationToken ct)
    {
        var doc = JsonSerializer.Deserialize(applyPayload, CliJsonContext.Default.JsonElement);
        var committed = doc.ValueKind == JsonValueKind.Object &&
            doc.TryGetProperty("outcome", out var outcomeEl) &&
            outcomeEl.ValueKind == JsonValueKind.String &&
            string.Equals(outcomeEl.GetString(), "Committed", StringComparison.Ordinal);
        if (!committed)
        {
            await CliOutput.WriteAsync(input, applyPayload, stdout, stderr, ct, _browserOpener, _isInteractive);
            stderr.WriteLine("Configuration was not committed; skipping --start.");
            return 1;
        }

        var statusReply = await SendAsync(input.SandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.EngineGetStatus, "{}", ct);
        var alreadyRunning = false;
        if (statusReply.IsSuccess)
        {
            try
            {
                var status = JsonSerializer.Deserialize(statusReply.Value, CliJsonContext.Default.NetworkStatusDto);
                alreadyRunning = status is not null && status.SupervisorReachable
                    && string.Equals(status.EnginePhase, "Running", StringComparison.Ordinal);
            }
            catch (JsonException)
            {
                alreadyRunning = false;
            }
        }

        if (alreadyRunning)
        {
            var runningCode = await CliOutput.WriteAsync(input, applyPayload, stdout, stderr, ct, _browserOpener, _isInteractive);
            if (runningCode == 0 && !input.Json)
            {
                stdout.WriteLine("Engine running.");
            }

            return runningCode;
        }

        var started = await SendAsync(input.SandboxRoot, IpcSocketKind.DaemonControl, IpcCommandKind.EngineStart, "{}", ct);
        if (started.TryGetError(out var startError))
        {
            stderr.WriteLine($"{startError.Message}\nConfiguration was imported and applied, but the engine failed to start. Check switchboard status.");
            return 1;
        }

        var code = await CliOutput.WriteAsync(input, applyPayload, stdout, stderr, ct, _browserOpener, _isInteractive);
        if (code == 0 && !input.Json)
        {
            stdout.WriteLine("Engine started.");
        }

        return code;
    }

    private async Task<Result<string>> SendAsync(string? root, IpcSocketKind socket, IpcCommandKind command,
        string payload, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var path = root + UnixSocketIpcClient.SocketSuffix(socket);
        var request = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, command, Guid.NewGuid().ToString("N"), payload);
        if (command is IpcCommandKind.ConfigApply or IpcCommandKind.ConfigValidate or IpcCommandKind.ConfigImport or IpcCommandKind.ConfigImportApply &&
            (payload.Length > IpcSocketPolicy.DaemonControlMaxFrameBytes || IpcFraming.EncodeRequest(request, socket).IsFailure))
            return new InvalidValueError("Encoded configuration exceeds the 1 MiB control.sock frame limit.");

        Result<IpcResponseFrame> result;
        try
        {
            result = await _transport.SendAsync(socket, path, request, ct);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            return UnixSocketIpcClient.Unreachable(socket, path);
        }

        if (result.TryGetError(out var transportError))
            return transportError is UnavailableError ? UnixSocketIpcClient.Unreachable(socket, path) : transportError;
        var frame = result.Value;
        if (frame.RequestId != request.RequestId || frame.ProtocolVersion != request.ProtocolVersion ||
            frame.Ok != (frame.Error is null) || (!frame.Ok && frame.PayloadJson is not null))
            return new ProtocolViolationError("ProtocolViolation: Inconsistent IPC response.");
        if (frame.Error is { } error)
        {
            var message = error.Code is ErrorCode.EngineError or ErrorCode.Internal ||
                !CliOutput.IsSingleLine(error.Message) ? "Request failed." : error.Message;
            return new Refusal(error.Code, message);
        }

        if (frame.PayloadJson is { } body) return body;
        if (socket == IpcSocketKind.RootLocal && command != IpcCommandKind.RootGetStatus) return "{}";
        return new ProtocolViolationError("ProtocolViolation: Missing IPC response payload.");
    }
}
