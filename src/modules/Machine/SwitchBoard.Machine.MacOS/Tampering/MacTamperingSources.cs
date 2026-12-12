using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.MacOS.Tampering;

/// <summary>Watched sets read in process without privileges.</summary>
public static class MacTamperingSources
{
    public static IReadOnlyList<IWatchedSetSource> CreateAllSources(IRunningMacOsVersionProvider versionProvider) =>
    [
        .. CreatePhase3Sources(versionProvider),
        new TrustedCertificatesSource(versionProvider),
        new AuthorizationSource(versionProvider),
        new AuthenticationSource(versionProvider),
        new ManagementProfilesSource(versionProvider),
    ];

    public static IReadOnlyList<IWatchedSetSource> CreatePhase3Sources(IRunningMacOsVersionProvider versionProvider)
    {
        ArgumentNullException.ThrowIfNull(versionProvider);
        return
        [
            new LaunchItemsSource(versionProvider),
            new SystemExtensionsSource(versionProvider),
            new SystemProxySource(versionProvider),
            new NameResolutionSource(versionProvider),
        ];
    }
}
