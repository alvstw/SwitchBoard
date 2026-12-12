using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal sealed class AuthenticationSource(
    IRunningMacOsVersionProvider versionProvider,
    string pamDirectory = "/private/etc/pam.d",
    string sshdConfig = "/private/etc/ssh/sshd_config",
    string sshdDirectory = "/private/etc/ssh/sshd_config.d")
    : WatchedSetSource(versionProvider, WatchedSet.Authentication,
        "/private/etc/pam.d, /private/etc/ssh/sshd_config, /private/etc/ssh/sshd_config.d")
{
    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken) =>
        WatchedFiles.ReadFolder(members, pamDirectory, "pam.d", string.Empty, cancellationToken, required: true, skipLinks: false)
            .Bind(() => WatchedFiles.ReadOptional(members, sshdConfig, "sshd_config"))
            .Bind(() => WatchedFiles.ReadFolder(members, sshdDirectory, "sshd_config.d", string.Empty, cancellationToken, skipLinks: false));
}
