using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS;

public static class MachineMacOSServiceCollectionExtensions
{
    /// <summary>
    /// Registers what reads this Mac's posture: the version of macOS it runs, and one source for each thing
    /// that is read, each handed the real call or the real file. They only read, and none starts a program.
    /// </summary>
    public static IServiceCollection AddMacOSPosture(this IServiceCollection services)
    {
        services.TryAddSingleton<IRunningSystem>(_ => new RunningSystem(MacSystem.KernelValue));

        // One reader of property lists for every source, with the limits for a file of this Mac's own.
        services.TryAddSingleton(_ => new PropertyListFile(new PropertyListReader(PropertyListLimits.Default)));

        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, SystemIntegritySource>(
            _ => new SystemIntegritySource(MacSystem.IntegrityConfiguration)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, SealedVolumeSource>(
            _ => new SealedVolumeSource(MacSystem.RootMount)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, GatekeeperSource>(
            _ => new GatekeeperSource(MacSystem.KernelValue)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, MalwareDataSource>(provider => new MalwareDataSource(
            provider.GetRequiredService<PropertyListFile>(),
            MalwareDataSource.DefinitionsFile,
            MalwareDataSource.RemoverFile)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, AutomaticUpdatesSource>(provider => new AutomaticUpdatesSource(
            provider.GetRequiredService<PropertyListFile>(),
            AutomaticUpdatesSource.PreferencesFile)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, SharingServicesSource>(provider => new SharingServicesSource(
            provider.GetRequiredService<PropertyListFile>(),
            SharingPlaces.OfThisMac)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, LoginWindowSource>(provider => new LoginWindowSource(
            provider.GetRequiredService<PropertyListFile>(),
            LoginWindowSource.PreferencesFile)));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IProtectionSource, AdministratorsSource>(
            _ => new AdministratorsSource(MacSystem.GroupMembers, AdministratorsSource.FlatFile)));

        return services;
    }
}
