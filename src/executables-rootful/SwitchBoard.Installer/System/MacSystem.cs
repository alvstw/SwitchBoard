using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;
using SwitchBoard.Transport;
using static SwitchBoard.Installer.Operations.InstallerStateStore;
using static SwitchBoard.Installer.Layout.InstallerLayout;

namespace SwitchBoard.Installer.System;

public sealed class MacSystem() : DarwinFiles(""), ISystem
{
    private const string Dscl = "/usr/bin/dscl";
    private const string GroupTool = "/usr/sbin/dseditgroup";
    private const string Security = "/usr/bin/security";
    private const string Launchctl = "/bin/launchctl";
    private readonly InstallerLayout _layout = new();
    private readonly Dictionary<string, uint> _ids = new(StringComparer.Ordinal);

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Only the keys compiled into the installer authorize live releases.
    internal ReleaseTrustRing ReadTrustRing() => Require(PinnedReleaseTrust.CreateCompiledTrustRing());

    protected override (uint User, uint Group) Ownership(string user, string group) =>
        (user == RootUser ? 0 : Id("/Users/" + user, "UniqueID"),
         group == WheelGroup ? 0 : Id("/Groups/" + group, "PrimaryGroupID"));

    public string? GetConsoleUser()
    {
        // /dev/console is a character device owned by the logged-in GUI desktop user (>= 500, excluding nobody),
        // or root (0) at loginwindow.
        return Native.LinkStatus("/dev/console", out var status) == 0 &&
            status.IsCharacterDevice &&
            status.Owner is >= 500 and < 65534
            ? Native.TryGetUserName(status.Owner)
            : null;
    }

    private uint Id(string record, string key)
    {
        if (!_ids.TryGetValue(record, out var value))
        {
            if (!uint.TryParse(Attribute(record, key), NumberStyles.None, CultureInfo.InvariantCulture, out value) || value == 0)
            {
                throw new IOException("Invalid service identity.");
            }

            _ids.Add(record, value);
        }

        return value;
    }

    private static string Attribute(string record, string key)
    {
        var result = Run(Dscl, ".", "-read", record, key).Trim();
        return result.StartsWith(key + ":", StringComparison.Ordinal)
            ? result[(key.Length + 1)..].Trim() : throw new IOException("Directory record was incomplete.");
    }

    public void EnsureServiceAccountAndGroup()
    {
        var users = Records("/Users", "UniqueID");
        var groups = Records("/Groups", "PrimaryGroupID");
        var used = users.Values.Concat(groups.Values).ToHashSet();
        foreach (var name in new[] { ServiceUser, OperatorsGroup })
        {
            if (!groups.TryGetValue(name, out var id))
            {
                id = Enumerable.Range(300, 200).First(candidate => !used.Contains(candidate));
                Run(GroupTool, "-o", "create", "-i", id.ToString(CultureInfo.InvariantCulture), "-r", "SwitchBoard", name);
                used.Add(id);
            }

            if (id <= 0 || groups.Any(pair => pair.Key != name && pair.Value == id) ||
                Id("/Groups/" + name, "PrimaryGroupID") != id)
            {
                throw new IOException("Refusing a conflicting SwitchBoard group.");
            }
        }

        const string record = "/Users/" + ServiceUser;
        var gid = Id("/Groups/" + ServiceUser, "PrimaryGroupID");
        if (!users.ContainsKey(ServiceUser))
        {
            var uid = Enumerable.Range(300, 200).First(candidate => !used.Contains(candidate));
            Run(Dscl, ".", "-create", record);
            Set("UserShell", "/usr/bin/false");
            Set("NFSHomeDirectory", "/var/empty");
            Set("IsHidden", "1");
            Set("Password", "*");
            Set("PrimaryGroupID", gid.ToString(CultureInfo.InvariantCulture));
            Set("UniqueID", uid.ToString(CultureInfo.InvariantCulture));
        }

        var serviceId = Id(record, "UniqueID");
        if (serviceId is < 300 or > 499 || users.Any(pair => pair.Key != ServiceUser && pair.Value == serviceId) ||
            Attribute(record, "UserShell") != "/usr/bin/false" || Attribute(record, "NFSHomeDirectory") != "/var/empty" ||
            Attribute(record, "PrimaryGroupID") != gid.ToString(CultureInfo.InvariantCulture))
        {
            throw new IOException("Refusing an incompatible service account.");
        }

        static void Set(string key, string value) => Run(Dscl, ".", "-create", record, key, value);

        static Dictionary<string, int> Records(string path, string attribute)
        {
            var records = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var line in Run(Dscl, ".", "-list", path, attribute).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length != 2 || !int.TryParse(fields[1], CultureInfo.InvariantCulture, out var id))
                {
                    throw new IOException("Cannot determine available account identifiers.");
                }

                records.Add(fields[0], id);
            }

            return records;
        }
    }

    public IReadOnlyList<string> ListOperators()
    {
        const string key = "GroupMembership:";
        var record = Run(Dscl, ".", "-read", "/Groups/" + OperatorsGroup);
        var members = record.Split('\n').SingleOrDefault(line => line.StartsWith(key, StringComparison.Ordinal));
        return members is null ? [] : members[key.Length..].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
    }

    public void AddOperator(string user) => Run(GroupTool, "-o", "edit", "-a", user, "-t", "user", OperatorsGroup);
    public void RemoveOperator(string user) => Run(GroupTool, "-o", "edit", "-d", user, "-t", "user", OperatorsGroup);

    // SECURITY INVARIANT: INV-TLS-NAME-CONSTRAINED
    public void InstallScopedSystemTrust(string caPemPath, string caSha256Hex, string policyString)
    {
        if (caPemPath != _layout.CaPemPath || policyString != DashboardHost)
        {
            throw new IOException("Only the scoped SwitchBoard trust policy is allowed.");
        }

        using var ca = CheckCa(caSha256Hex);
        TrustFor(ca).Install(caSha256Hex);
    }

    public void RemoveScopedSystemTrust(string caSha256Hex)
    {
        using var ca = CheckCa(caSha256Hex);
        TrustFor(ca).Remove(caSha256Hex);
    }

    private ScopedTrust TrustFor(X509Certificate2 ca) =>
        new(_layout.CaPemPath, arguments => Execute(Security, arguments), () => Native.HasAdminTrustSettings(ca));

    private X509Certificate2 CheckCa(string expected)
    {
        RequireFingerprint(expected);
        var ca = X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(ReadFileBounded(_layout.CaPemPath, 16384)));
        if (Convert.ToHexStringLower(SHA256.HashData(ca.RawData)) == expected)
        {
            return ca;
        }

        ca.Dispose();
        throw new IOException("The CA does not match the recorded fingerprint.");
    }

    private static void RequireFingerprint(string fingerprint)
    {
        if (!MihomoReleaseCatalog.IsSha256Hex(fingerprint))
        {
            throw new IOException("Invalid recorded CA fingerprint.");
        }
    }

    internal delegate (int ExitCode, string Output, string Error) SecurityCommand(params string[] arguments);

    internal sealed class ScopedTrust(string caPemPath, SecurityCommand security, Func<bool> hasAdminTrust)
    {
        private const string Keychain = "/Library/Keychains/System.keychain";

        internal void Install(string fingerprint)
        {
            RequireFingerprint(fingerprint);
            try
            {
                var result = security("add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-s", DashboardHost,
                    "-k", Keychain, caPemPath);
                if (result.ExitCode != 0)
                {
                    throw AddFailure(result.ExitCode, result.Error);
                }
            }
            catch (Exception failure) when (failure is IOException or OperationCanceledException)
            {
                // security can insert the certificate before macOS asks for trust authorization.
                try
                {
                    Remove(fingerprint);
                }
                catch (Exception cleanup) when (cleanup is IOException or OperationCanceledException or Win32Exception)
                {
                    var reason = failure is IOException ? failure.Message : "security add-trusted-cert timed out.";
                    throw new IOException($"{reason} Could not verify CA cleanup. Check admin trust and System.keychain.", cleanup);
                }

                throw;
            }
        }

        internal void Remove(string fingerprint)
        {
            RequireFingerprint(fingerprint);
            var removal = security("remove-trusted-cert", "-d", caPemPath);
            if (hasAdminTrust())
            {
                throw new IOException("The SwitchBoard CA still has macOS admin trust settings.");
            }

            if (Matches() != 0)
            {
                var deletion = security("delete-certificate", "-Z", fingerprint, Keychain);
                if (Matches() != 0 || deletion.ExitCode != 0)
                {
                    throw new IOException("Could not remove the SwitchBoard CA from System.keychain.");
                }
            }

            // A retry can find the setting already absent. Accept it only after reading back both stores.
            if (removal.ExitCode is not (0 or 1))
            {
                throw new IOException($"security remove-trusted-cert failed with exit code {removal.ExitCode}.");
            }

            int Matches()
            {
                var listing = security("find-certificate", "-a", "-Z", Keychain);
                return listing.ExitCode == 0 ? CountMatches(listing.Output, fingerprint)
                    : throw new IOException("Could not inspect System.keychain.");
            }
        }

        internal static IOException AddFailure(int exitCode, string error) =>
            error.Contains("Unable to obtain authorization", StringComparison.OrdinalIgnoreCase)
                ? new IOException("macOS denied admin trust authorization (omit --trust-system-ca for headless install and run 'switchboard trust-ca' in a desktop session).")
                : new IOException($"security add-trusted-cert failed with exit code {exitCode}.");

        internal static int CountMatches(string output, string fingerprint)
        {
            RequireFingerprint(fingerprint);
            const string prefix = "SHA-256 hash:";
            var seen = false;
            var matches = 0;
            foreach (var line in output.AsSpan().EnumerateLines())
            {
                if (!line.StartsWith("SHA-256", StringComparison.Ordinal))
                {
                    continue;
                }

                var hash = line.StartsWith(prefix, StringComparison.Ordinal) ? line[prefix.Length..].Trim() : default;
                if (hash.Length != fingerprint.Length || hash.ContainsAnyExcept("0123456789abcdefABCDEF"))
                {
                    throw new IOException("Invalid SHA-256 fingerprint in System.keychain listing.");
                }

                seen = true;
                if (hash.Equals(fingerprint, StringComparison.OrdinalIgnoreCase))
                {
                    matches++;
                }
            }

            return seen || output.Length == 0 ? matches : throw new IOException("Unrecognized System.keychain listing.");
        }
    }

    public void LoadServiceJob(string plistPath) => Launchd().Load(plistPath);

    public void UnloadServiceJob(string label, string plistPath) => Launchd().Unload(label, plistPath);

    public ServiceJobPresence CheckServiceJobPresence(string label) => Launchd().CheckPresence(label);

    private LaunchdServiceController Launchd() =>
        new(_layout, (timeout, arguments) => Execute(Launchctl, null, timeout, arguments), TimeProvider.System);

    internal delegate (int ExitCode, string Output, string Error) LaunchctlCommand(TimeSpan timeout, params string[] arguments);

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT
    // Only SwitchBoard's own launchd labels and plist paths are managed. Unload observes domain removal
    // via `launchctl print` within one monotonic budget before returning, Load bounds retries strictly to
    // transient exit code 5 teardown races, and neither echoes raw utility stderr.
    internal sealed class LaunchdServiceController(
        InstallerLayout layout,
        LaunchctlCommand launchctl,
        TimeProvider clock,
        Action<TimeSpan>? delay = null)
    {
        internal static readonly TimeSpan UnloadTimeout = TimeSpan.FromSeconds(15);
        internal static readonly TimeSpan BootstrapTimeout = TimeSpan.FromSeconds(5);
        internal static readonly TimeSpan PresenceTimeout = TimeSpan.FromSeconds(5);
        internal static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(250);
        private readonly Action<TimeSpan> _delay = delay ?? (interval => Task.Delay(interval, clock).GetAwaiter().GetResult());

        internal ServiceJobPresence CheckPresence(string label)
        {
            ValidateKnownLabel(label);
            try
            {
                var result = launchctl(PresenceTimeout, "print", "system/" + label);
                return result.ExitCode switch
                {
                    0 => ServiceJobPresence.Loaded,
                    3 or 113 => ServiceJobPresence.Absent,
                    _ => ServiceJobPresence.Indeterminate,
                };
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or Win32Exception)
            {
                return ServiceJobPresence.Indeterminate;
            }
        }

        internal void Load(string plistPath)
        {
            var label = ResolveLoadLabel(plistPath);
            var target = "system/" + label;
            var start = clock.GetTimestamp();
            int? lastExitCode = null;
            while (true)
            {
                var remaining = BootstrapTimeout - clock.GetElapsedTime(start);
                if (remaining < PollInterval)
                {
                    throw new IOException(lastExitCode is { } code
                        ? $"launchctl bootstrap {target} failed with exit code {code}."
                        : $"Timed out waiting for launchd to bootstrap {target}.");
                }

                var result = launchctl(remaining, "bootstrap", "system", plistPath);
                if (result.ExitCode == 0)
                {
                    return;
                }

                lastExitCode = result.ExitCode;
                remaining = BootstrapTimeout - clock.GetElapsedTime(start);
                if (result.ExitCode != 5 || remaining < PollInterval + PollInterval)
                {
                    throw new IOException($"launchctl bootstrap {target} failed with exit code {result.ExitCode}.");
                }

                _delay(PollInterval);
            }
        }

        internal void Unload(string label, string plistPath)
        {
            ValidateUnloadTarget(label, plistPath);
            var target = "system/" + label;
            var start = clock.GetTimestamp();
            var result = launchctl(UnloadTimeout, "bootout", target);
            if (result.ExitCode is not (0 or 3 or 113))
            {
                if (result.ExitCode == 5)
                {
                    var checkBudget = UnloadTimeout - clock.GetElapsedTime(start);
                    if (checkBudget >= PollInterval && launchctl(checkBudget, "print", target).ExitCode is 3 or 113)
                    {
                        return;
                    }
                }

                throw new IOException($"launchctl bootout {target} failed with exit code {result.ExitCode}.");
            }

            int? lastPrintExit = null;
            while (true)
            {
                var remaining = UnloadTimeout - clock.GetElapsedTime(start);
                if (remaining < PollInterval)
                {
                    throw new IOException(lastPrintExit is null or 0
                        ? $"Timed out waiting for launchd to unload {target}."
                        : $"Could not confirm launchd unload of {target} (launchctl print exited with code {lastPrintExit}).");
                }

                var status = launchctl(remaining, "print", target);
                if (status.ExitCode is 3 or 113)
                {
                    return;
                }

                lastPrintExit = status.ExitCode;
                remaining = UnloadTimeout - clock.GetElapsedTime(start);
                if (remaining < PollInterval + PollInterval)
                {
                    throw new IOException(status.ExitCode == 0
                        ? $"Timed out waiting for launchd to unload {target}."
                        : $"Could not confirm launchd unload of {target} (launchctl print exited with code {status.ExitCode}).");
                }

                _delay(PollInterval);
            }
        }

        private static void ValidateKnownLabel(string label)
        {
            if (label is not (LaunchdJobRenderer.RootLabel or LaunchdJobRenderer.DaemonLabel or LaunchdJobRenderer.UpdaterLabel))
            {
                throw new IOException("Unexpected launchd service label.");
            }
        }

        private string ResolveLoadLabel(string plistPath) => plistPath switch
        {
            _ when string.Equals(plistPath, layout.RootPlistPath, StringComparison.Ordinal) => LaunchdJobRenderer.RootLabel,
            _ when string.Equals(plistPath, layout.DaemonPlistPath, StringComparison.Ordinal) => LaunchdJobRenderer.DaemonLabel,
            _ => throw new IOException("Unexpected launchd plist path."),
        };

        private void ValidateUnloadTarget(string label, string plistPath)
        {
            var valid = (label, plistPath) switch
            {
                (LaunchdJobRenderer.RootLabel, var path) => string.Equals(path, layout.RootPlistPath, StringComparison.Ordinal),
                (LaunchdJobRenderer.DaemonLabel, var path) => string.Equals(path, layout.DaemonPlistPath, StringComparison.Ordinal),
                (LaunchdJobRenderer.UpdaterLabel, var path) => string.Equals(path, layout.UpdaterPlistPath, StringComparison.Ordinal),
                _ => false,
            };
            if (!valid)
            {
                throw new IOException("Unexpected launchd service label or plist path.");
            }
        }
    }

    public ServiceJobStatus? InspectServiceJob(string label)
    {
        if (label is not (LaunchdJobRenderer.RootLabel or LaunchdJobRenderer.DaemonLabel))
        {
            throw new IOException("Unexpected launchd service label.");
        }

        try
        {
            var result = Execute(Launchctl, "print", "system/" + label);
            return result.ExitCode == 0 ? ParseLaunchctlPrint(label, result.Output) : null;
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or Win32Exception)
        {
            return null;
        }
    }

    internal static ServiceJobStatus? ParseLaunchctlPrint(string label, string output)
    {
        string? state = null, jobState = null, signal = null;
        int? runs = null, lastExitCode = null;
        var seen = false;
        foreach (var rawLine in output.AsSpan().EnumerateLines())
        {
            // Top-level job properties in `launchctl print` have a single leading tab;
            // nested endpoint/socket dictionaries use two or more tabs.
            if (rawLine.Length < 2 || rawLine[0] != '\t' || rawLine[1] == '\t')
            {
                continue;
            }

            var line = rawLine[1..].Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (key.SequenceEqual("state"))
            {
                state = SanitizeLaunchctlToken(value);
                seen |= state is not null;
            }
            else if (key.SequenceEqual("job state"))
            {
                jobState = SanitizeLaunchctlToken(value);
                seen |= jobState is not null;
            }
            else if (key.SequenceEqual("runs") &&
                int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedRuns))
            {
                runs = parsedRuns;
                seen = true;
            }
            else if (key.SequenceEqual("last exit code"))
            {
                seen = true;
                if (!value.Equals("(never exited)", StringComparison.OrdinalIgnoreCase))
                {
                    var end = 0;
                    while (end < value.Length && char.IsAsciiDigit(value[end]))
                    {
                        end++;
                    }

                    if (end > 0 && int.TryParse(value[..end], NumberStyles.None, CultureInfo.InvariantCulture, out var code))
                    {
                        lastExitCode = code;
                    }
                }
            }
            else if (key.SequenceEqual("last terminating signal"))
            {
                signal = SanitizeLaunchctlToken(value);
                seen |= signal is not null;
            }
        }

        return seen ? new ServiceJobStatus(label, state, jobState, runs, lastExitCode, signal) : null;

        static string? SanitizeLaunchctlToken(ReadOnlySpan<char> value)
        {
            var length = Math.Min(value.Length, 32);
            if (length == 0)
            {
                return null;
            }

            Span<char> buffer = stackalloc char[length];
            var written = 0;
            for (var i = 0; i < length; i++)
            {
                var ch = value[i];
                if (char.IsAsciiLetterOrDigit(ch) || ch is ' ' or '_' or '-' or ':')
                {
                    buffer[written++] = ch;
                }
            }

            var text = buffer[..written].Trim().ToString();
            return text.Length == 0 ? null : text;
        }
    }

    // SECURITY INVARIANT: PRES-ROOT-PLACEMENT & INV-ROOT-CLOSED-CONFIG & INV-NO-PRIV-DOWNLOADS
    // Resolve active.yaml strictly to engine/revisions/rev-<N>/config.yaml, verify its pin and schema,
    // stage a private snapshot plus required geodata inside engine/, and validate offline under sandbox-exec.
    public void VerifyEngineConfigOffline(string enginePath, string configPath, Action? verifyEngineBeforeExecution = null) =>
        new OfflineConfigVerifier(this, _layout, (executable, arguments, environment) => RunWithEnvironment(executable, environment, arguments))
            .Verify(enginePath, configPath, verifyEngineBeforeExecution);

    internal sealed class OfflineConfigVerifier(
        DarwinFiles files,
        InstallerLayout layout,
        Action<string, string[], IReadOnlyDictionary<string, string>?> run)
    {
        internal OfflineConfigVerifier(DarwinFiles files, InstallerLayout layout, Action<string, string[]> run)
            : this(files, layout, (executable, arguments, _) => run(executable, arguments))
        {
        }
        internal void Verify(string enginePath, string configPath, Action? verifyEngineBeforeExecution = null)
        {
            if (configPath != layout.ActiveConfigPath || !enginePath.StartsWith(layout.ReleasesDir + "/", StringComparison.Ordinal))
            {
                throw new IOException("Unexpected validation paths.");
            }

            var target = files.ReadLink(configPath);
            if (target is null)
            {
                return; // No configuration has been activated yet.
            }

            if (Native.LinkStatus(files.PhysicalPath(configPath), out var link) != 0 ||
                !link.IsSymbolicLink || (!files.IsSandbox && link.Owner != 0))
            {
                throw new IOException("Unsafe active configuration link.");
            }

            var revision = ParseRevision(Path.GetFileName(Path.GetDirectoryName(target)));
            if (revision == 0)
            {
                throw new IOException("Active configuration link does not point to a valid revision.");
            }

            var revisionDir = FormattableString.Invariant($"{layout.EngineRevisionsDir}/rev-{revision}");
            var revisionConfig = revisionDir + "/config.yaml";
            var revisionPin = revisionDir + "/sha256";
            if (!string.Equals(target, files.PhysicalPath(revisionConfig), StringComparison.Ordinal))
            {
                throw new IOException("Active configuration link escapes the revisions directory.");
            }

            if (!files.HasPermissions(revisionConfig, Modes.PrivateFile, RootUser, WheelGroup) ||
                !files.HasPermissions(revisionPin, Modes.PrivateFile, RootUser, WheelGroup))
            {
                throw new IOException("Unsafe active configuration permissions.");
            }

            var configBytes = files.ReadFileBounded(revisionConfig, NetworkLimits.MaxCompiledConfigBytes);
            var pinBytes = files.ReadFileBounded(revisionPin, 64);
            var expectedDigest = Encoding.ASCII.GetString(pinBytes);
            var actualDigest = Convert.ToHexStringLower(SHA256.HashData(configBytes));
            if (configBytes.Length == 0 || !string.Equals(actualDigest, expectedDigest, StringComparison.Ordinal))
            {
                throw new IOException("Active configuration digest mismatch.");
            }

            if (MihomoConfigVerifier.VerifyYaml(configBytes, layout.EngineProvidersDir).IsFailure)
            {
                throw new IOException("Active configuration failed structural verification.");
            }

            if (!files.HasPermissions(enginePath, Modes.PublicDir, RootUser, WheelGroup))
            {
                throw new IOException("Unsafe staged engine permissions.");
            }

            var scratch = layout.EngineDir + "/verify-" + Guid.NewGuid().ToString("N");
            var physicalScratch = files.PhysicalPath(scratch);
            if (physicalScratch.Any(ch => ch is '"' or '\\' || char.IsControl(ch)))
            {
                throw new IOException("Unsafe validation directory path.");
            }

            files.EnsureDirectory(scratch, Modes.PrivateDir, RootUser, WheelGroup);
            try
            {
                var stagedConfig = scratch + "/active.yaml";
                files.PlaceFileAtomically(stagedConfig, configBytes, Modes.PrivateFile, RootUser, WheelGroup);

                var yaml = Encoding.UTF8.GetString(configBytes);
                var requiredAssets = new Dictionary<GeodataKind, MihomoGeodataAsset>();
                foreach (var asset in MihomoGeodataCatalog.RequiredAssets(yaml))
                {
                    requiredAssets[asset.Kind] = asset;
                }

                var geodataMode = MihomoGeodataCatalog.IsGeodataModeEnabled(yaml);
                foreach (var providerPath in MihomoGeodataCatalog.ReferencedRuleProviderPaths(yaml))
                {
                    var fileName = Path.GetFileName(providerPath);
                    var expectedRulePath = layout.EngineProvidersDir + "/rule/" + fileName;
                    if (!string.Equals(providerPath, files.PhysicalPath(expectedRulePath), StringComparison.Ordinal)
                        && !string.Equals(providerPath, expectedRulePath, StringComparison.Ordinal))
                    {
                        throw new IOException("Active configuration references an unverified rule provider path.");
                    }

                    var providerBytes = files.ReadFileBounded(expectedRulePath, 16 * 1024 * 1024);
                    if (MihomoConfigVerifier.VerifyProviderPayload("rule", fileName, providerBytes).IsFailure)
                    {
                        throw new IOException("Referenced rule provider failed structural verification.");
                    }

                    foreach (var asset in MihomoGeodataCatalog.RequiredAssetsForRuleProvider(fileName, providerBytes, geodataMode))
                    {
                        requiredAssets[asset.Kind] = asset;
                    }
                }

                foreach (var asset in requiredAssets.Values)
                {
                    var source = layout.EngineGeodataDir + "/" + asset.StoredFileName;
                    if (!files.Exists(source))
                    {
                        throw new IOException("Required geodata asset is not installed.");
                    }

                    var assetBytes = files.ReadFileBounded(source, MihomoGeodataCatalog.MaxAssetBytes);
                    if (MihomoGeodataCatalog.VerifyGeodataIntegrity(asset.Kind, assetBytes).IsFailure)
                    {
                        throw new IOException("Required geodata asset failed structural verification.");
                    }

                    files.PlaceFileAtomically(scratch + "/" + asset.EngineFileName, assetBytes,
                        Modes.PrivateFile, RootUser, WheelGroup);
                }

                var safeProviders = files.PhysicalPath(layout.EngineProvidersDir);
                if (safeProviders.Contains(':', StringComparison.Ordinal))
                {
                    throw new IOException("Unsafe providers directory path.");
                }

                verifyEngineBeforeExecution?.Invoke();
                run("/usr/bin/sandbox-exec",
                [
                    "-p",
                    "(version 1)(allow default)(deny network*)(deny process-fork)(deny file-write*)" +
                    "(allow file-write* (subpath \"" + physicalScratch + "\"))",
                    files.PhysicalPath(enginePath),
                    "-d",
                    physicalScratch,
                    "-t",
                    "-f",
                    files.PhysicalPath(stagedConfig),
                ],
                new Dictionary<string, string>(StringComparer.Ordinal) { ["SAFE_PATHS"] = safeProviders });
            }
            finally
            {
                files.DeleteDirectoryRecursive(scratch);
            }
        }

        private static long ParseRevision(string? name) =>
            name is not null && name.StartsWith("rev-", StringComparison.Ordinal) && name.Length > 4 && name[4] != '0' &&
            long.TryParse(name.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : 0;
    }

    public void RequestRootLocalUnseal(string localSockPath)
    {
        Request(localSockPath, IpcCommandKind.GuardUnseal);
        if (Exists(_layout.SystemProxyJournalPath))
        {
            throw new IOException("Root has not cleared the system proxy journal.");
        }
    }

    public void CheckRootStatus(string localSockPath) => Request(localSockPath, IpcCommandKind.RootGetStatus);

    private static void Request(string path, IpcCommandKind command)
    {
        const IpcSocketKind kind = IpcSocketKind.RootLocal;
        var id = Guid.NewGuid().ToString("N");
        var frame = IpcFraming.EncodeRequest(new(IpcSocketPolicy.ProtocolVersion, command, id), kind);
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        using var deadline = new CancellationTokenSource(IpcSocketPolicy.DefaultIoDeadline);
        try
        {
            socket.ConnectAsync(new UnixDomainSocketEndPoint(path), deadline.Token).AsTask().GetAwaiter().GetResult();
            if (Native.PeerIdentity((int)socket.SafeHandle.DangerousGetHandle(), out var uid, out _) != 0 || uid != 0)
            {
                throw new IOException("The local socket peer is not Root.");
            }

            using var stream = new NetworkStream(socket);
            stream.WriteAsync(frame.Value, deadline.Token).AsTask().GetAwaiter().GetResult();
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            stream.ReadExactlyAsync(header, deadline.Token).AsTask().GetAwaiter().GetResult();
            if (!IpcFraming.ReadPayloadLength(header, kind).TryGetValue(out var size))
            {
                throw new IOException("Root returned an invalid frame length.");
            }

            var bytes = new byte[size];
            stream.ReadExactlyAsync(bytes, deadline.Token).AsTask().GetAwaiter().GetResult();
            if (!IpcFraming.DecodeResponsePayload(bytes, kind).TryGetValue(out var response) ||
                response.RequestId != id || !response.Ok || response.Error is not null)
            {
                throw new IOException("Root did not acknowledge the local request.");
            }
        }
        catch (OperationCanceledException ex) when (deadline.IsCancellationRequested)
        {
            throw new OperationCanceledException($"Timed out waiting for Root response to {command} on local.sock.", ex);
        }
    }

    public void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash)
    {
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            var endpointLabel = address.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{address}]:{port}" : $"{address}:{port}";
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            try
            {
                using var tcp = new TcpClient(address.AddressFamily);
                tcp.ConnectAsync(address, port, deadline.Token).AsTask().GetAwaiter().GetResult();
                using var tls = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
                    cert is X509Certificate2 leaf &&
                    Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo())) == expectedLeafPublicKeyHash);
                tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, deadline.Token)
                    .GetAwaiter().GetResult();
            }
            catch (OperationCanceledException ex) when (deadline.IsCancellationRequested)
            {
                throw new OperationCanceledException($"Timed out waiting for daemon HTTPS TLS handshake on {endpointLabel}.", ex);
            }
            catch (global::System.Security.Authentication.AuthenticationException ex)
            {
                throw new global::System.Security.Authentication.AuthenticationException(
                    $"Daemon HTTPS TLS certificate verification failed on {endpointLabel}.", ex);
            }
            catch (SocketException ex)
            {
                throw new IOException($"Daemon HTTPS listener on {endpointLabel} failed ({ex.SocketErrorCode}).", ex);
            }
            catch (IOException ex)
            {
                throw new IOException($"Daemon HTTPS TLS handshake on {endpointLabel} failed.", ex);
            }
        }
    }

    internal static string Run(string executable, params string[] arguments) =>
        RunWithEnvironment(executable, null, arguments);

    internal static string RunWithEnvironment(
        string executable,
        IReadOnlyDictionary<string, string>? environment,
        params string[] arguments)
    {
        var result = Execute(executable, environment, arguments);
        return result.ExitCode == 0 ? result.Output :
            throw new IOException($"{Path.GetFileName(executable)} failed with exit code {result.ExitCode}.");
    }

    private static (int ExitCode, string Output, string Error) Execute(string executable, params string[] arguments) =>
        Execute(executable, null, null, arguments);

    private static (int ExitCode, string Output, string Error) Execute(
        string executable,
        IReadOnlyDictionary<string, string>? environment,
        params string[] arguments) =>
        Execute(executable, environment, null, arguments);

    private static (int ExitCode, string Output, string Error) Execute(
        string executable,
        IReadOnlyDictionary<string, string>? environment,
        TimeSpan? commandTimeout,
        params string[] arguments)
    {
        var start = new ProcessStartInfo(executable)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = "/",
        };
        start.Environment.Clear();
        start.Environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin";
        if (environment is not null)
        {
            foreach (var (key, value) in environment)
            {
                start.Environment[key] = value;
            }
        }
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new IOException("Could not start macOS utility.");
        process.StandardInput.Close();
        using var deadline = new CancellationTokenSource(commandTimeout ?? TimeSpan.FromSeconds(30));
        var outputLimit = executable switch
        {
            Dscl => 256 * 1024,
            Launchctl when arguments is ["print", ..] => 64 * 1024,
            Security when arguments is ["find-certificate", ..] => 4 * 1024 * 1024,
            _ => 0,
        };
        var allowOutputTruncation = executable == Launchctl && arguments is ["print", ..];
        try
        {
            var output = Drain(process.StandardOutput.BaseStream, outputLimit, allowOutputTruncation, deadline.Token);
            var error = Drain(process.StandardError.BaseStream, executable == Security ? 4096 : 0, true, deadline.Token);
            Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token)).WaitAsync(deadline.Token)
                .GetAwaiter().GetResult();
            return (process.ExitCode, output.GetAwaiter().GetResult(), error.GetAwaiter().GetResult());
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit(2000);
            }
        }

        static async Task<string> Drain(Stream stream, int limit, bool allowTruncation, CancellationToken cancellation)
        {
            using var capture = new MemoryStream();
            var buffer = new byte[4096];
            var truncated = false;
            int length;
            while ((length = await stream.ReadAsync(buffer, cancellation)) > 0)
            {
                if (limit != 0)
                {
                    var count = Math.Min(length, limit - (int)capture.Length);
                    capture.Write(buffer, 0, count);
                    truncated |= count != length;
                }
            }

            // Drain both pipes to EOF, but never treat a partial listing as proof of absence.
            return truncated && !allowTruncation ? throw new IOException("macOS utility response exceeded the size limit.")
                : Encoding.UTF8.GetString(capture.GetBuffer(), 0, (int)capture.Length);
        }
    }
}
