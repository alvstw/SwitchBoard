using System.Text;
using SwitchBoard.Installer.Layout;

namespace SwitchBoard.Installer.System;

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT. No process, account, socket or trust store is contacted.
public class SandboxSystem : DarwinFiles, ISystem
{
    private readonly List<string> _operations = [];
    private readonly HashSet<string> _loadedJobs = new(StringComparer.Ordinal);
    private readonly string _members;

    public SandboxSystem(string sandboxRoot) : base(sandboxRoot)
    {
        if (!IsSandbox || string.IsNullOrWhiteSpace(sandboxRoot) ||
            new[] { "/Library", "/System", "/usr", "/private/etc" }.Any(path =>
                RootPrefix.Equals(path, StringComparison.OrdinalIgnoreCase) ||
                RootPrefix.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Supply a private sandbox directory.", nameof(sandboxRoot));
        }

        _members = RootPrefix + "/.switchboard-operators";
    }

    public IReadOnlyList<string> Operations => _operations.AsReadOnly();
    protected override void Record(string operation) => _operations.Add(operation);
    protected override (uint User, uint Group) Ownership(string user, string group) => (0, 0);

    public virtual string? GetConsoleUser() => null;

    public void EnsureServiceAccountAndGroup() => Record("EnsureServiceAccountAndGroup _switchboard _switchboard_ops");
    public IReadOnlyList<string> ListOperators() => Exists(_members)
        ? Encoding.UTF8.GetString(ReadFileBounded(_members, 16384)).Split('\n', StringSplitOptions.RemoveEmptyEntries)
        : [];

    public void AddOperator(string user) => SaveOperators(ListOperators().Append(user).Distinct(StringComparer.Ordinal));
    public void RemoveOperator(string user) => SaveOperators(ListOperators().Where(name => name != user));

    private void SaveOperators(IEnumerable<string> members) =>
        PlaceFileAtomically(_members, Encoding.UTF8.GetBytes(string.Join("\n", members.Order(StringComparer.Ordinal))),
            Modes.PrivateFile, InstallerLayout.RootUser, InstallerLayout.WheelGroup);

    public void InstallScopedSystemTrust(string caPemPath, string caSha256Hex, string policyString) =>
        Record($"InstallScopedSystemTrust simulated ssl {policyString} {caSha256Hex}");
    public void RemoveScopedSystemTrust(string caSha256Hex) => Record($"RemoveScopedSystemTrust simulated {caSha256Hex}");
    public virtual void LoadServiceJob(string plistPath)
    {
        var checkedPath = CheckedPath(plistPath);
        _loadedJobs.Add(Path.GetFileNameWithoutExtension(checkedPath));
        Record($"LoadServiceJob {checkedPath}");
    }

    public virtual void UnloadServiceJob(string label, string plistPath)
    {
        _loadedJobs.Remove(label);
        Record($"UnloadServiceJob {label} {CheckedPath(plistPath)}");
    }

    public virtual ServiceJobPresence CheckServiceJobPresence(string label) =>
        _loadedJobs.Contains(label) ? ServiceJobPresence.Loaded : ServiceJobPresence.Absent;

    public virtual ServiceJobStatus? InspectServiceJob(string label) => null;
    public virtual void VerifyEngineConfigOffline(string enginePath, string configPath, Action? verifyEngineBeforeExecution = null)
    {
        verifyEngineBeforeExecution?.Invoke();
        Record($"VerifyEngineConfigOffline {CheckedPath(enginePath)} -t -f {CheckedPath(configPath)}");
    }
    public virtual void RequestRootLocalUnseal(string localSockPath) =>
        Record($"RequestRootLocalUnseal RestoreSystemProxy {CheckedPath(localSockPath)}");
    public virtual void CheckRootStatus(string localSockPath) => Record($"CheckRootStatus {CheckedPath(localSockPath)}");
    public virtual void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash) =>
        Record($"CheckDaemonTlsKey {host}:{port} {expectedLeafPublicKeyHash}");
}
