using System.Collections.Frozen;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Xml.Linq;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Installer.Fsm;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Http;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.MacOS;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Network.Mihomo.Importer;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Domain.Preferences;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Release;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Transport;

namespace SwitchBoard.Architecture.Tests;

// SECURITY INVARIANT: INV-DDD-BOUNDARIES
// Enforces private constructors on domain VOs/aggregates, strict bounded-context folders,
// I/O-free Domain assemblies, network-free Machine assemblies, decoupled Mihomo verifier/compiler,
// and isolated Foundation assemblies.
public sealed class DddPatternEnforcementTests
{
    private static readonly Assembly KernelAssembly = typeof(Error).Assembly;
    private static readonly Assembly TransportAssembly = typeof(IpcFraming).Assembly;
    private static readonly Assembly ReleaseAssembly = typeof(ReleaseVersion).Assembly;
    private static readonly Assembly CompositionAssembly = typeof(SwitchBoardRuntime).Assembly;
    private static readonly Assembly DaemonAssembly = typeof(SwitchBoardDaemonHost).Assembly;
    private static readonly Assembly CliAssembly = typeof(SwitchBoard.Cli.SwitchBoardCliApp).Assembly;
    private static readonly Assembly InstallerAssembly = typeof(InstallReconcileFsm).Assembly;
    private static readonly Assembly RootMacOsAssembly = typeof(MacGuardTunnelDevice).Assembly;
    private static readonly Assembly RootAssembly = typeof(RootSupervisorCoordinator).Assembly;

    private static readonly Assembly PlatformContractsAssembly = typeof(AccessPermission).Assembly;
    private static readonly Assembly PlatformAbstractionsAssembly = typeof(IMessageBus).Assembly;
    private static readonly Assembly PlatformDomainAssembly = typeof(AccessToken).Assembly;
    private static readonly Assembly PlatformInternalAssembly = typeof(IAccessTokenRepository).Assembly;
    private static readonly Assembly PlatformApplicationAssembly = typeof(StaticMessageBus).Assembly;
    private static readonly Assembly PlatformPersistenceAssembly = typeof(PlatformStoreMigration).Assembly;

    private static readonly Assembly NetworkContractsAssembly = typeof(TrafficMode).Assembly;
    private static readonly Assembly NetworkAbstractionsAssembly = typeof(INetworkReadinessQuery).Assembly;
    private static readonly Assembly NetworkDomainAssembly = typeof(NetworkConfiguration).Assembly;
    private static readonly Assembly NetworkInternalAssembly = typeof(IEngineConfigCompiler).Assembly;
    private static readonly Assembly NetworkApplicationAssembly = typeof(NetworkApplicationServices).Assembly;
    private static readonly Assembly NetworkPersistenceAssembly = typeof(NetworkStoreMigration).Assembly;
    private static readonly Assembly NetworkMacOsAssembly = typeof(MacRouteTableReader).Assembly;
    private static readonly Assembly NetworkHttpAssembly = typeof(OutboundAddressPolicy).Assembly;
    private static readonly Assembly NetworkMihomoAssembly = typeof(MihomoConstants).Assembly;
    private static readonly Assembly NetworkMihomoImporterAssembly = typeof(MihomoConfigImporter).Assembly;
    private static readonly Assembly NetworkMihomoControlAssembly = typeof(MihomoSocketControllerClient).Assembly;

    private static readonly Assembly MachineContractsAssembly = typeof(Protection).Assembly;
    private static readonly Assembly MachineAbstractionsAssembly = typeof(IMachineReadinessQuery).Assembly;
    private static readonly Assembly MachineDomainAssembly = typeof(MachinePosture).Assembly;
    private static readonly Assembly MachineInternalAssembly = typeof(IProtectionSource).Assembly;
    private static readonly Assembly MachineApplicationAssembly = typeof(MachineHandlers).Assembly;
    private static readonly Assembly MachinePersistenceAssembly = typeof(MachineStoreMigration).Assembly;
    private static readonly Assembly MachineMacOsAssembly = typeof(BoundedPostureScanner).Assembly;

    private static readonly Assembly[] MachineAssemblies =
    [
        MachineContractsAssembly,
        MachineAbstractionsAssembly,
        MachineDomainAssembly,
        MachineInternalAssembly,
        MachineApplicationAssembly,
        MachinePersistenceAssembly,
        MachineMacOsAssembly,
    ];

    private static readonly Assembly[] AllTrackedAssemblies =
    [
        KernelAssembly,
        TransportAssembly,
        ReleaseAssembly,
        CompositionAssembly,
        DaemonAssembly,
        CliAssembly,
        InstallerAssembly,
        RootMacOsAssembly,
        RootAssembly,
        PlatformContractsAssembly,
        PlatformAbstractionsAssembly,
        PlatformDomainAssembly,
        PlatformInternalAssembly,
        PlatformApplicationAssembly,
        PlatformPersistenceAssembly,
        NetworkContractsAssembly,
        NetworkAbstractionsAssembly,
        NetworkDomainAssembly,
        NetworkInternalAssembly,
        NetworkApplicationAssembly,
        NetworkPersistenceAssembly,
        NetworkMacOsAssembly,
        NetworkHttpAssembly,
        NetworkMihomoAssembly,
        NetworkMihomoImporterAssembly,
        NetworkMihomoControlAssembly,
        .. MachineAssemblies,
    ];

    private static readonly Assembly[] DomainAssemblies =
    [
        PlatformDomainAssembly,
        NetworkDomainAssembly,
        MachineDomainAssembly,
    ];

    private static readonly string[] AllowedCliReferences =
    [
        "SwitchBoard.Kernel",
        "SwitchBoard.Transport",
        "SwitchBoard.Release",
        "SwitchBoard.Platform.Contracts",
        "SwitchBoard.Network.Contracts",
        "SwitchBoard.Machine.Contracts",
    ];

    private static readonly string[] AllowedDaemonReferences =
    [
        "SwitchBoard.Kernel",
        "SwitchBoard.Transport",
        "SwitchBoard.Release",
        "SwitchBoard.Platform.Contracts",
        "SwitchBoard.Platform.Abstractions",
        "SwitchBoard.Network.Contracts",
        "SwitchBoard.Network.Abstractions",
        "SwitchBoard.Machine.Contracts",
        "SwitchBoard.Machine.Abstractions",
        "SwitchBoard.Composition",
    ];

    private static readonly string[] DomainProjectDirectories =
    [
        "src/platform/SwitchBoard.Platform.Domain",
        "src/modules/Network/SwitchBoard.Network.Domain",
        "src/modules/Machine/SwitchBoard.Machine.Domain",
    ];

    private static readonly string[] ForbiddenDomainReferenceAssemblies =
    [
        "System.IO.FileSystem",
        "System.Net.Http",
        "System.Net.Sockets",
    ];

    private static readonly FrozenSet<string> AllowedReadOnlyProjectionTypes = FrozenSet.ToFrozenSet(
        [
            "MemberChange",
            "SetComparison",
            "StoredSet",
            "StoredMember",
            "ApprovedMember",
            "ApprovedSet",
            "WatchedMember",
        ],
        StringComparer.Ordinal);

    private static readonly Type[] RequiredAggregateTypes =
    [
        typeof(AccessToken),
        typeof(ControlAuditEntry),
        typeof(NetworkConfiguration),
        typeof(ProxyGroup),
        typeof(RecoveryPolicy),
        typeof(UserPreferences),
        typeof(MachineBaseline),
    ];

    public static TheoryData<string, string[]> ExpectedBoundedContextFolders => new()
    {
        { "src/platform/SwitchBoard.Platform.Domain", ["Access", "Audit", "Preferences"] },
        { "src/platform/SwitchBoard.Platform.Internal", ["Access", "Audit", "Preferences"] },
        { "src/modules/Network/SwitchBoard.Network.Domain", ["Configuration", "Connectivity", "Engine", "Routing"] },
        { "src/modules/Network/SwitchBoard.Network.Internal", ["Configuration", "Connectivity", "Engine", "Routing"] },
        { "src/modules/Machine/SwitchBoard.Machine.Domain", ["Posture", "Tampering"] },
        { "src/modules/Machine/SwitchBoard.Machine.Internal", ["Posture", "Tampering"] },
    };

    [Fact]
    public void AllTrackedAssemblies_LoadDistinctExpectedIdentities()
    {
        var names = AllTrackedAssemblies
            .Select(static assembly => assembly.GetName().Name)
            .ToList();

        Assert.Equal(33, names.Distinct(StringComparer.Ordinal).Count());

        var sourceRoot = Path.Combine(ContextLeakBoundaryTests.FindRepositoryRoot(), "src");
        var expected = ContextLeakBoundaryTests.EnumerateFilesExcludingBuildOutput(sourceRoot, "*.csproj")
            .Select(static path => XDocument.Load(path).Descendants("AssemblyName").SingleOrDefault()?.Value
                ?? Path.GetFileNameWithoutExtension(path));
        Assert.Equal(expected.Order(StringComparer.Ordinal), names.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void DomainValueObjectsAndAggregates_HaveZeroPublicInstanceConstructors()
    {
        var checkedTypes = new List<Type>();
        var violations = new List<string>();

        foreach (var assembly in DomainAssemblies)
        {
            foreach (var type in assembly.GetTypes())
            {
                if (!ShouldEnforcePrivateConstructors(type))
                {
                    continue;
                }

                checkedTypes.Add(type);

                var publicCtors = type.GetConstructors(BindingFlags.Public | BindingFlags.Instance);
                if (publicCtors.Length > 0)
                {
                    violations.Add($"{type.FullName} declares {publicCtors.Length} public instance constructor(s).");
                }
            }
        }

        Assert.True(checkedTypes.Count >= 50, $"Expected at least 50 checked domain VOs/aggregates, found {checkedTypes.Count}.");
        foreach (var aggregate in RequiredAggregateTypes)
        {
            Assert.Contains(aggregate, checkedTypes);
        }

        Assert.Empty(violations);
    }

    [Theory]
    [MemberData(nameof(ExpectedBoundedContextFolders))]
    public void DomainAndInternalProjects_ContainOnlyBoundedContextFolders(string relativeProjectDir, string[] expectedFolders)
    {
        var root = ContextLeakBoundaryTests.FindRepositoryRoot();
        var projectDir = Path.Combine(root, relativeProjectDir);
        Assert.True(Directory.Exists(projectDir), $"Expected directory '{relativeProjectDir}' to exist.");

        var actualFolders = Directory
            .EnumerateDirectories(projectDir)
            .Select(Path.GetFileName)
            .Where(static name => name is not null and not "bin" and not "obj")
            .Select(static name => name!)
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(expectedFolders.Order(StringComparer.Ordinal).ToArray(), actualFolders);

        var strayRootCsFiles = Directory
            .EnumerateFiles(projectDir, "*.cs", SearchOption.TopDirectoryOnly)
            .Select(Path.GetFileName)
            .ToList();
        Assert.Empty(strayRootCsFiles);

        foreach (var folder in actualFolders)
        {
            var folderCsFiles = ContextLeakBoundaryTests
                .EnumerateFilesExcludingBuildOutput(Path.Combine(projectDir, folder), "*.cs")
                .ToList();
            Assert.NotEmpty(folderCsFiles);
        }
    }

    [Fact]
    public void DomainAssemblies_HaveZeroIoAndNetworkTransportReferences()
    {
        var violations = new List<string>();

        foreach (var assembly in DomainAssemblies)
        {
            var assemblyName = assembly.GetName().Name!;
            var references = GetReferencedAssemblyNames(assembly);

            Assert.Contains("SwitchBoard.Kernel", references);

            foreach (var reference in references)
            {
                if (ForbiddenDomainReferenceAssemblies.Contains(reference, StringComparer.Ordinal))
                {
                    violations.Add($"{assemblyName} references forbidden assembly '{reference}'.");
                }
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void DomainSourceFiles_ContainZeroSystemIoUsings()
    {
        var root = ContextLeakBoundaryTests.FindRepositoryRoot();
        var violations = new List<string>();

        foreach (var relativeProjectDir in DomainProjectDirectories)
        {
            var projectDir = Path.Combine(root, relativeProjectDir);
            var files = ContextLeakBoundaryTests.EnumerateFilesExcludingBuildOutput(projectDir, "*.cs").ToList();
            Assert.NotEmpty(files);

            foreach (var file in files)
            {
                var content = File.ReadAllText(file);
                if (content.Contains("using System.IO", StringComparison.Ordinal))
                {
                    var relativePath = Path.GetRelativePath(root, file).Replace(Path.DirectorySeparatorChar, '/');
                    violations.Add($"{relativePath} contains 'using System.IO'.");
                }
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void MachineAssemblies_HaveZeroSystemNetOrNetworkModuleReferences()
    {
        var violations = new List<string>();

        foreach (var assembly in MachineAssemblies)
        {
            var assemblyName = assembly.GetName().Name!;
            var references = GetReferencedAssemblyNames(assembly);

            foreach (var reference in references)
            {
                if (MatchesPrefix(reference, "System.Net") || MatchesPrefix(reference, "SwitchBoard.Network"))
                {
                    violations.Add($"{assemblyName} references forbidden assembly '{reference}'.");
                }
            }
        }

        Assert.Empty(violations);
    }

    // SB2006 covers every tracked assembly outside the privileged set, including shared adapters.
    [Fact]
    public void UnprivilegedAssemblies_NeverReferencePrivilegedAssemblies()
    {
        Assembly[] privileged = [RootAssembly, RootMacOsAssembly, NetworkMihomoControlAssembly, InstallerAssembly];
        var forbidden = privileged.Select(static assembly => assembly.GetName().Name!)
            .ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        var violations =
            from assembly in AllTrackedAssemblies.Except(privileged)
            from reference in GetReferencedAssemblyNames(assembly)
            where forbidden.Contains(reference)
            select $"{assembly.GetName().Name} references privileged assembly '{reference}'.";

        Assert.Empty(violations);
    }

    // SB2007: the operator client uses only the .NET runtime, foundation and contracts.
    [Fact]
    public void Cli_ReferencesOnlyRuntimeFoundationAndContractsAndHasNoDependents()
    {
        Assert.Equal("switchboard", CliAssembly.GetName().Name);

        // Use the base runtime's files, since the test process also loads ASP.NET Core and NuGet packages.
        var runtimeAssemblies = Directory.EnumerateFiles(RuntimeEnvironment.GetRuntimeDirectory(), "*.dll")
            .Select(Path.GetFileNameWithoutExtension)
            .ToFrozenSet(StringComparer.Ordinal);
        Assert.All(GetReferencedAssemblyNames(CliAssembly), reference =>
        {
            if (!runtimeAssemblies.Contains(reference))
            {
                Assert.Contains(reference, AllowedCliReferences);
            }
        });

        Assert.All(AllTrackedAssemblies.Where(static assembly => assembly != CliAssembly), assembly =>
            Assert.DoesNotContain("switchboard", GetReferencedAssemblyNames(assembly), StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public void CliProject_PublishesNativeAotWithoutPackagesOrExtraDependencies()
    {
        var root = ContextLeakBoundaryTests.FindRepositoryRoot();
        var project = XDocument.Load(Path.Combine(root, "src/executables/SwitchBoard.Cli/SwitchBoard.Cli.csproj"));
        Assert.Equal("true", Assert.Single(project.Descendants("PublishAot")).Value);
        Assert.Empty(project.Descendants("PackageReference"));
        Assert.Empty(project.Descendants("FrameworkReference"));

        // Unused project references need not appear in the compiled assembly.
        Assert.All(project.Descendants("ProjectReference"), reference =>
        {
            var include = Assert.IsType<string>((string?)reference.Attribute("Include"));
            Assert.Contains(Path.GetFileNameWithoutExtension(include.Replace('\\', '/')), AllowedCliReferences);
        });
    }

    // SB2004 allows the daemon to reach private implementations only through composition.
    [Fact]
    public void Daemon_ReferencesOnlyCompositionAndPublicFaces()
    {
        var references = GetSwitchBoardReferences(DaemonAssembly).ToList();
        Assert.Contains("SwitchBoard.Composition", references);
        Assert.All(references, reference => Assert.Contains(reference, AllowedDaemonReferences));
    }

    [Fact]
    public void Composition_PublicApiExposesOnlyCompositionAndPublicFaces()
    {
        const BindingFlags flags = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var type in CompositionAssembly.GetExportedTypes())
        {
            if (type.BaseType is { } baseType)
            {
                CheckType(baseType);
            }

            Assert.All(type.GetInterfaces(), CheckType);
            Assert.All(type.GetGenericArguments(), CheckConstraints);
            Assert.All(type.GetFields(flags), field => CheckType(field.FieldType));

            // Public accessors include property, indexer and event signatures.
            foreach (var member in type.GetMembers(flags).OfType<MethodBase>())
            {
                Assert.All(member.GetParameters(), parameter => CheckType(parameter.ParameterType));
                if (member is MethodInfo method)
                {
                    CheckType(method.ReturnType);
                    Assert.All(method.GetGenericArguments(), CheckConstraints);
                }
            }
        }

        static void CheckConstraints(Type parameter) => Assert.All(parameter.GetGenericParameterConstraints(), CheckType);

        static void CheckType(Type type)
        {
            if (type.GetElementType() is { } element)
            {
                CheckType(element);
                return;
            }

            var name = type.Assembly.GetName().Name!;
            if (name.StartsWith("SwitchBoard", StringComparison.OrdinalIgnoreCase))
            {
                Assert.Contains(name, AllowedDaemonReferences);
            }

            Assert.All(type.GetGenericArguments(), CheckType);
        }
    }

    [Fact]
    public void MihomoAdapterAndLegacyImporter_AreMutuallyDecoupled()
    {
        var adapterRefs = GetReferencedAssemblyNames(NetworkMihomoAssembly);
        var importerRefs = GetReferencedAssemblyNames(NetworkMihomoImporterAssembly);

        Assert.Contains("SwitchBoard.Kernel", adapterRefs);
        Assert.Contains("SwitchBoard.Network.Internal", adapterRefs);
        Assert.Contains("SwitchBoard.Kernel", importerRefs);
        Assert.Contains("SwitchBoard.Network.Internal", importerRefs);

        Assert.DoesNotContain("SwitchBoard.Network.Mihomo.Importer", adapterRefs);
        Assert.DoesNotContain("SwitchBoard.Network.Mihomo", importerRefs);
        Assert.DoesNotContain("SwitchBoard.Network.Mihomo.Control", adapterRefs);
        Assert.DoesNotContain("SwitchBoard.Network.Mihomo.Control", importerRefs);
        Assert.DoesNotContain("SwitchBoard.Network.Mihomo.Importer", GetReferencedAssemblyNames(RootAssembly));
        Assert.DoesNotContain("SwitchBoard.Network.Mihomo.Importer", GetReferencedAssemblyNames(InstallerAssembly));
    }

    [Fact]
    public void FoundationAssemblies_EnforceStrictSwitchBoardIsolation()
    {
        Assert.Empty(GetSwitchBoardReferences(KernelAssembly));
        Assert.Equal("SwitchBoard.Kernel", Assert.Single(GetSwitchBoardReferences(TransportAssembly)));
        Assert.Equal("SwitchBoard.Kernel", Assert.Single(GetSwitchBoardReferences(ReleaseAssembly)));
    }

    [Theory]
    [InlineData(typeof(ReleaseVersion))]
    [InlineData(typeof(UpdatePolicy))]
    [InlineData(typeof(EngineBinaryState))]
    [InlineData(typeof(BundleManifest))]
    [InlineData(typeof(ChannelManifest))]
    [InlineData(typeof(ReleaseSigningPublicKey))]
    [InlineData(typeof(ReleaseTrustRing))]
    public void ReleaseValueObjects_HaveZeroPublicInstanceConstructors(Type type)
    {
        Assert.Same(ReleaseAssembly, type.Assembly);
        Assert.Empty(type.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
    }

    // SECURITY INVARIANT: INV-INSTALLER-ISOLATED
    [Fact]
    public void Installer_ReferencesOnlyAllowedAssembliesAndHasNoDependents()
    {
        string[] allowed =
        [
            "SwitchBoard.Kernel",
            "SwitchBoard.Transport",
            "SwitchBoard.Release",
            "SwitchBoard.Network.Contracts",
            "SwitchBoard.Network.Internal",
            "SwitchBoard.Network.Mihomo",
        ];
        Assert.All(GetSwitchBoardReferences(InstallerAssembly), reference => Assert.Contains(reference, allowed));

        var installerName = InstallerAssembly.GetName().Name;
        Assert.DoesNotContain(AllTrackedAssemblies, assembly =>
            assembly != InstallerAssembly
            && assembly.GetReferencedAssemblies().Any(reference =>
                string.Equals(reference.Name, installerName, StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public void RoutePrefix_HasZeroPublicInstanceConstructors()
    {
        Assert.Same(RootMacOsAssembly, typeof(RoutePrefix).Assembly);
        Assert.Empty(typeof(RoutePrefix).GetConstructors(BindingFlags.Public | BindingFlags.Instance));
    }

    // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED
    // Check SB2005 against compiled references, including the supervisor's executable name.
    [Fact]
    public void RootMacOs_ReferencesOnlyAllowedFoundationAndNetworkContracts()
    {
        string[] allowed =
        [
            "SwitchBoard.Kernel",
            "SwitchBoard.Transport",
            "SwitchBoard.Network.Contracts",
        ];
        Assert.All(GetSwitchBoardReferences(RootMacOsAssembly), reference => Assert.Contains(reference, allowed));
    }

    [Fact]
    public void MihomoControl_ReferencesOnlyAllowedNetworkAndKernelAssemblies()
    {
        string[] allowed =
        [
            "SwitchBoard.Kernel",
            "SwitchBoard.Network.Contracts",
            "SwitchBoard.Network.Domain",
            "SwitchBoard.Network.Internal",
            "SwitchBoard.Network.Mihomo",
        ];
        Assert.All(GetSwitchBoardReferences(NetworkMihomoControlAssembly), reference => Assert.Contains(reference, allowed));
    }

    [Fact]
    public void RootSupervisor_ReferencesOnlyAllowedTcbAssembliesAndHasNoDependents()
    {
        string[] allowed =
        [
            "SwitchBoard.Kernel",
            "SwitchBoard.Transport",
            "SwitchBoard.Release",
            "SwitchBoard.Network.Contracts",
            "SwitchBoard.Network.Domain",
            "SwitchBoard.Network.Internal",
            "SwitchBoard.Network.Mihomo",
            "SwitchBoard.Network.Mihomo.Control",
            "SwitchBoard.Root.MacOS",
        ];
        Assert.All(GetSwitchBoardReferences(RootAssembly), reference => Assert.Contains(reference, allowed));

        Assert.All(AllTrackedAssemblies.Where(static assembly => assembly != RootAssembly), assembly =>
        {
            var references = GetReferencedAssemblyNames(assembly);
            Assert.DoesNotContain(RootAssembly.GetName().Name!, references, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(RootMacOsAssembly.GetName().Name!, references, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(NetworkMihomoControlAssembly.GetName().Name!, references, StringComparer.OrdinalIgnoreCase);
        });
    }

    // Executables can use a binary name such as switchboard-installer instead of the project name.
    private static IEnumerable<string> GetSwitchBoardReferences(Assembly assembly) =>
        GetReferencedAssemblyNames(assembly)
            .Where(static name => name.StartsWith("SwitchBoard", StringComparison.OrdinalIgnoreCase));

    private static bool ShouldEnforcePrivateConstructors(Type type)
    {
        for (var current = type; current is not null; current = current.DeclaringType)
        {
            if (current.GetCustomAttribute<CompilerGeneratedAttribute>() is not null
                || current.Name.StartsWith('<'))
            {
                return false;
            }
        }

        if (type.IsAbstract
            || type.IsEnum
            || type.IsInterface
            || typeof(Delegate).IsAssignableFrom(type))
        {
            return false;
        }

        if (typeof(Error).IsAssignableFrom(type) || typeof(DomainEvent).IsAssignableFrom(type))
        {
            return false;
        }

        if (IsFsmRecordType(type))
        {
            return false;
        }

        if (AllowedReadOnlyProjectionTypes.Contains(type.Name))
        {
            return false;
        }

        return true;
    }

    private static bool IsFsmRecordType(Type type)
    {
        var name = type.Name;
        if (name.EndsWith("State", StringComparison.Ordinal)
            || name.EndsWith("Event", StringComparison.Ordinal)
            || name.EndsWith("Effect", StringComparison.Ordinal)
            || name.StartsWith("Fsm", StringComparison.Ordinal)
            || name.Contains("Transition", StringComparison.Ordinal))
        {
            return true;
        }

        for (var current = type.BaseType; current is not null && current != typeof(object); current = current.BaseType)
        {
            if (current.Name.EndsWith("Event", StringComparison.Ordinal)
                || current.Name.EndsWith("Effect", StringComparison.Ordinal)
                || current.Name.EndsWith("State", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> GetReferencedAssemblyNames(Assembly assembly) =>
        [.. assembly.GetReferencedAssemblies().Select(static reference => reference.Name!).Order(StringComparer.Ordinal)];

    private static bool MatchesPrefix(string reference, string prefix) =>
        string.Equals(reference, prefix, StringComparison.Ordinal)
        || reference.StartsWith(prefix + ".", StringComparison.Ordinal);
}
