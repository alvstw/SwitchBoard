using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal delegate UnitResult CertificateCall(
    Func<Fingerprint, PropertyListArray, UnitResult> admin,
    Func<Fingerprint, UnitResult> system,
    CancellationToken cancellationToken);

internal sealed class TrustedCertificatesSource(IRunningMacOsVersionProvider versionProvider, CertificateCall readCertificates)
    : WatchedSetSource(versionProvider, WatchedSet.TrustedCertificates,
        "Administrator trust settings, /Library/Keychains/System.keychain")
{
    internal TrustedCertificatesSource(IRunningMacOsVersionProvider versionProvider)
        : this(versionProvider, SecurityFramework.ReadCertificates)
    {
    }

    protected override UnitResult Read(WatchedMembers members, CancellationToken cancellationToken)
    {
        // One certificate can occur in both domains. A change of trust keeps the certificate identity.
        UnitResult Admin(Fingerprint der, PropertyListArray settings) =>
            WatchedProperties.Add(members, $"admin/{der.Value}", new Dictionary<string, PropertyListValue>
            {
                ["settings"] = settings,
            });

        return readCertificates(Admin, der => members.Add($"system/{der.Value}", der), cancellationToken);
    }
}
