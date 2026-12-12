using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS;

/// <summary>Creates one read-only source per protection. No macOS access occurs during construction.</summary>
public static class MacPostureSources
{
    public static IReadOnlyList<IProtectionSource> CreateDefaultSources(IRunningMacOsVersionProvider versionProvider)
    {
        ArgumentNullException.ThrowIfNull(versionProvider);
        var files = new PropertyListFile(new PropertyListReader(PropertyListLimits.Default));

        AutomaticUpdatesSource Update(Protection protection, string key) =>
            new(versionProvider, files, protection, AutomaticUpdatesSource.PreferencesFile, key);

        SharingServicesSource Sharing(Protection protection) =>
            new(versionProvider, files, protection, SharingPlaces.OfThisMac);

        return
        [
            new SystemIntegritySource(versionProvider, MacSystem.IntegrityConfiguration),
            new SealedVolumeSource(versionProvider, MacSystem.RootMount),
            new GatekeeperSource(versionProvider, MacSystem.KernelValue),
            new MalwareDataSource(versionProvider, files, Protection.MalwareDefinitions, MalwareDataSource.DefinitionsFile, MalwareDataSource.DefinitionsIdentifier),
            new MalwareDataSource(versionProvider, files, Protection.MalwareRemover, MalwareDataSource.RemoverFile, MalwareDataSource.RemoverIdentifier),
            Update(Protection.AutomaticUpdateCheck, "AutomaticCheckEnabled"),
            Update(Protection.AutomaticUpdateDownload, "AutomaticDownload"),
            Update(Protection.AutomaticSystemUpdates, "AutomaticallyInstallMacOSUpdates"),
            Update(Protection.AutomaticConfigurationData, "ConfigDataInstall"),
            Update(Protection.AutomaticCriticalUpdates, "CriticalUpdateInstall"),
            Sharing(Protection.RemoteLogin),
            Sharing(Protection.ScreenSharing),
            Sharing(Protection.RemoteManagement),
            Sharing(Protection.FileSharing),
            Sharing(Protection.RemoteAppleEvents),
            new LoginWindowSource(versionProvider, files, Protection.AutomaticLogin, LoginWindowSource.PreferencesFile),
            new LoginWindowSource(versionProvider, files, Protection.GuestAccount, LoginWindowSource.PreferencesFile),
            new AdministratorsSource(versionProvider, MacSystem.GroupMembers, AdministratorsSource.FlatFile),
        ];
    }
}
