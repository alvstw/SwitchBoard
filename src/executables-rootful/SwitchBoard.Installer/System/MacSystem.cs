using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Installer.Layout;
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

    public void LoadServiceJob(string plistPath) => Run(Launchctl, "bootstrap", "system", plistPath);

    public void UnloadServiceJob(string label, string plistPath)
    {
        var result = Execute(Launchctl, "bootout", "system/" + label);
        if (result.ExitCode is not (0 or 3 or 113))
        {
            throw new IOException($"Could not unload {label}.");
        }
    }

    public void VerifyEngineConfigOffline(string enginePath, string configPath)
    {
        if (configPath != _layout.ActiveConfigPath || !enginePath.StartsWith(_layout.ReleasesDir + "/", StringComparison.Ordinal))
        {
            throw new IOException("Unexpected validation paths.");
        }

        if (!Exists(configPath))
        {
            return; // No configuration has been activated yet.
        }

        if (Native.LinkStatus(configPath, out var config) != 0 || !config.IsRegularFile ||
            config.Links != 1 || config.Owner != 0 || (config.Mode & 0x3F) != 0 ||
            Native.LinkStatus(enginePath, out var engine) != 0 || !engine.IsRegularFile ||
            engine.Links != 1 || engine.Owner != 0 || (engine.Mode & 0x12) != 0)
        {
            throw new IOException("Unsafe active configuration or staged engine permissions.");
        }

        var scratch = _layout.StateDir + "/verify-" + Guid.NewGuid().ToString("N");
        EnsureDirectory(scratch, Modes.PrivateDir, RootUser, WheelGroup);
        try
        {
            Run("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)(deny process-fork)" +
                "(deny file-write*)(allow file-write* (subpath \"" + scratch + "\"))",
                enginePath, "-d", scratch, "-t", "-f", configPath);
        }
        finally
        {
            DeleteDirectoryRecursive(scratch);
        }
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

    public void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            using var tcp = new TcpClient(address.AddressFamily);
            tcp.ConnectAsync(address, port, deadline.Token).AsTask().GetAwaiter().GetResult();
            using var tls = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
                cert is X509Certificate2 leaf &&
                Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo())) == expectedLeafPublicKeyHash);
            tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, deadline.Token)
                .GetAwaiter().GetResult();
        }
    }

    private static string Run(string executable, params string[] arguments)
    {
        var result = Execute(executable, arguments);
        return result.ExitCode == 0 ? result.Output :
            throw new IOException($"{Path.GetFileName(executable)} failed with exit code {result.ExitCode}.");
    }

    private static (int ExitCode, string Output, string Error) Execute(string executable, params string[] arguments)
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
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new IOException("Could not start macOS utility.");
        process.StandardInput.Close();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var outputLimit = executable switch
        {
            Dscl => 256 * 1024,
            Security when arguments is ["find-certificate", ..] => 4 * 1024 * 1024,
            _ => 0,
        };
        try
        {
            var output = Drain(process.StandardOutput.BaseStream, outputLimit, false, deadline.Token);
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
