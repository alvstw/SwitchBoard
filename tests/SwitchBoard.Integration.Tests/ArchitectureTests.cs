using System.Reflection;
using System.Text.RegularExpressions;
using CSharpFunctionalExtensions;
using SwitchBoard.CodeGen;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Enforces the boundaries drawn in local/design/structure.md: who owns a project, what of it is its public
/// face, and what may reach the rest. The build stops a project file that crosses a line; these tests look at
/// what was compiled. An assembly reference appears in metadata only when code actually uses it, so they see
/// real dependencies rather than project file intent.
/// </summary>
public sealed partial class ArchitectureTests
{
    private const string OutputLibrary = "SwitchBoard.Output";
    private const string Kernel = "SwitchBoard.Kernel";
    private const string TransportLibrary = "SwitchBoard.Transport";
    private const string PlatformContracts = "SwitchBoard.Platform.Contracts";
    private const string PlatformAbstractions = "SwitchBoard.Platform.Abstractions";
    private const string PlatformDomain = "SwitchBoard.Platform.Domain";
    private const string PlatformInternal = "SwitchBoard.Platform.Internal";
    private const string PlatformApplication = "SwitchBoard.Platform.Application";
    private const string PlatformPersistence = "SwitchBoard.Platform.Persistence";
    private const string NetworkContracts = "SwitchBoard.Network.Contracts";
    private const string NetworkAbstractions = "SwitchBoard.Network.Abstractions";
    private const string NetworkDomain = "SwitchBoard.Network.Domain";
    private const string NetworkInternal = "SwitchBoard.Network.Internal";
    private const string NetworkApplication = "SwitchBoard.Network.Application";
    private const string NetworkPersistence = "SwitchBoard.Network.Persistence";
    private const string Mihomo = "SwitchBoard.Network.Mihomo";
    private const string MihomoEngineUi = "SwitchBoard.Network.Mihomo.WebUi";
    private const string NetworkMacOS = "SwitchBoard.Network.MacOS";
    private const string MachineContracts = "SwitchBoard.Machine.Contracts";
    private const string MachineAbstractions = "SwitchBoard.Machine.Abstractions";
    private const string MachineDomain = "SwitchBoard.Machine.Domain";
    private const string MachineInternal = "SwitchBoard.Machine.Internal";
    private const string MachineApplication = "SwitchBoard.Machine.Application";
    private const string MachinePersistence = "SwitchBoard.Machine.Persistence";
    private const string MachineMacOS = "SwitchBoard.Machine.MacOS";
    private const string Composition = "SwitchBoard.Composition";
    private const string Daemon = "SwitchBoard.Daemon";
    private const string Cli = "switchboard";
    private const string CodeGenerator = "SwitchBoard.CodeGen";

    private const string Platform = "Platform";

    private const string EntityFramework = "Microsoft.EntityFrameworkCore";
    private const string Sqlite = "Microsoft.Data.Sqlite";
    private const string AspNetCore = "Microsoft.AspNetCore";
    private const string FastEndpoints = "FastEndpoints";
    private const string Http = "System.Net.Http";
    private const string Sockets = "System.Net.Sockets";
    private const string Networking = "System.Net";
    private const string Extensions = "Microsoft.Extensions";
    private const string Wolverine = "Wolverine";
    private const string JasperFx = "JasperFx";
    private const string FunctionalExtensions = "CSharpFunctionalExtensions";
    private const string ReverseProxy = "Yarp";
    private const string Terminal = "Spectre.Console";

    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);

    private static readonly string[] BuildOutput =
        [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];

    /// <summary>
    /// Every assembly of ours that was built, found where this test runs rather than listed, so that a new
    /// project cannot go unnoticed. The web gateway and the installer are not among them: each stands apart from
    /// all of these and is held to that by its own tests.
    /// </summary>
    private static readonly Dictionary<string, Assembly> Assemblies = Directory
        .EnumerateFiles(AppContext.BaseDirectory, "*.dll")
        .Select(file => Path.GetFileNameWithoutExtension(file))
        .Where(name => name == Cli || name.StartsWith("SwitchBoard.", StringComparison.Ordinal))
        .Where(name => !name.EndsWith(".Tests", StringComparison.Ordinal))
        .ToDictionary(name => name, name => Assembly.Load(new AssemblyName(name)));

    /// <summary>The owners: the platform and every module. Each one is known by having a Contracts assembly.</summary>
    private static readonly string[] Owners =
        [.. Assemblies.Keys.Where(name => name.EndsWith(".Contracts", StringComparison.Ordinal)).Select(name => name.Split('.')[1])];

    /// <summary>
    /// The one exception to "private means private": a program that may use a private assembly of a module.
    /// The build keeps the same list in Directory.Build.targets.
    /// </summary>
    private static readonly (string Program, string Private)[] Exceptions = [(Daemon, MihomoEngineUi)];

    /// <summary>Which SwitchBoard assemblies each assembly may use. Anything not listed is a boundary violation.</summary>
    public static TheoryData<string, string[]> AllowedSwitchBoardReferences => new()
    {
        { OutputLibrary, [] },
        { TransportLibrary, [] },
        { Kernel, [] },
        { PlatformContracts, [] },
        { PlatformAbstractions, [Kernel, PlatformContracts] },
        { PlatformDomain, [Kernel, PlatformContracts] },
        { PlatformInternal, [Kernel, PlatformContracts, PlatformDomain] },
        { PlatformApplication, [Kernel, PlatformContracts, PlatformAbstractions, PlatformDomain, PlatformInternal] },
        { PlatformPersistence, [Kernel, PlatformContracts, PlatformAbstractions, PlatformDomain, PlatformInternal] },
        { NetworkContracts, [PlatformContracts] },
        { NetworkAbstractions, [] },
        { NetworkDomain, [Kernel, NetworkContracts] },
        { NetworkInternal, [Kernel, NetworkContracts, NetworkDomain] },
        { NetworkApplication, [Kernel, PlatformContracts, PlatformAbstractions, NetworkContracts, NetworkAbstractions, NetworkDomain, NetworkInternal] },
        { NetworkPersistence, [Kernel, PlatformAbstractions, NetworkContracts, NetworkDomain, NetworkInternal] },
        { Mihomo, [Kernel, NetworkContracts, NetworkDomain, NetworkInternal] },
        { MihomoEngineUi, [Kernel, NetworkContracts, NetworkDomain, NetworkInternal, Mihomo] },
        { NetworkMacOS, [NetworkContracts, NetworkDomain, NetworkInternal] },
        { MachineContracts, [PlatformContracts] },
        { MachineAbstractions, [] },
        { MachineDomain, [Kernel, MachineContracts] },
        { MachineInternal, [Kernel, MachineContracts, MachineDomain] },
        { MachineApplication, [Kernel, PlatformContracts, PlatformAbstractions, MachineContracts, MachineAbstractions, MachineDomain, MachineInternal] },
        { MachinePersistence, [Kernel, PlatformAbstractions, MachineContracts, MachineDomain, MachineInternal] },
        { MachineMacOS, [Kernel, MachineContracts, MachineDomain, MachineInternal] },
        {
            Composition,
            [
                Kernel, PlatformContracts, PlatformAbstractions, PlatformDomain, PlatformInternal, PlatformApplication, PlatformPersistence,
                NetworkContracts, NetworkDomain, NetworkInternal, NetworkApplication, NetworkPersistence, Mihomo, NetworkMacOS,
                MachineContracts, MachineDomain, MachineInternal, MachineApplication, MachinePersistence, MachineMacOS,
            ]
        },
        {
            Daemon,
            [
                TransportLibrary, Kernel, PlatformContracts, PlatformAbstractions, NetworkContracts, NetworkAbstractions, MachineContracts, MachineAbstractions,
                Composition, MihomoEngineUi,
            ]
        },
        { Cli, [OutputLibrary, TransportLibrary, Kernel, PlatformContracts, PlatformAbstractions, NetworkContracts, MachineContracts, Composition] },
        { CodeGenerator, [Composition] },
    };

    /// <summary>Technology each assembly must stay free of.</summary>
    public static TheoryData<string, string[]> ForbiddenTechnology => new()
    {
        // The foundation is used by root programs too, so it stays free of everything.
        { OutputLibrary, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions, ReverseProxy, Terminal] },
        { TransportLibrary, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions, ReverseProxy, Terminal] },
        { Kernel, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, Terminal] },

        // Values, a pure model, and the ports that speak in it.
        { PlatformContracts, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions, Terminal] },
        { NetworkContracts, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions, Terminal] },
        { NetworkAbstractions, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions, Terminal] },
        { MachineContracts, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Extensions, Wolverine, JasperFx, FunctionalExtensions, Terminal] },
        { MachineAbstractions, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Extensions, Wolverine, JasperFx, FunctionalExtensions, Terminal] },
        { PlatformDomain, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, Terminal] },
        { NetworkDomain, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, Terminal] },
        { PlatformInternal, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, Terminal] },
        { NetworkInternal, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, Terminal] },
        { MachineDomain, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Extensions, Wolverine, JasperFx, Terminal] },
        { MachineInternal, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Extensions, Wolverine, JasperFx, Terminal] },

        { PlatformAbstractions, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Terminal] },
        { PlatformApplication, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Terminal] },
        { NetworkApplication, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Terminal] },
        { PlatformPersistence, [AspNetCore, FastEndpoints, Http, Sockets, Wolverine, JasperFx, Terminal] },
        { NetworkPersistence, [AspNetCore, FastEndpoints, Http, Sockets, Wolverine, JasperFx, ReverseProxy, Terminal] },
        { Mihomo, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Wolverine, JasperFx, ReverseProxy, Terminal] },
        { NetworkMacOS, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Wolverine, JasperFx, FunctionalExtensions, ReverseProxy, Terminal] },

        // The machine module reads this Mac and sends nothing anywhere: none of it can name a connection.
        { MachineApplication, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Terminal] },
        { MachinePersistence, [AspNetCore, FastEndpoints, Networking, Wolverine, JasperFx, ReverseProxy, Terminal] },
        { MachineMacOS, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Networking, Wolverine, JasperFx, ReverseProxy, Terminal] },

        // The one adapter that has to listen for a browser and relay the engine's own protocol.
        { MihomoEngineUi, [EntityFramework, Sqlite, FastEndpoints, Wolverine, JasperFx, Sockets, Terminal] },
        { Composition, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Terminal] },

        // The programs are handed the modules already wired, so neither knows how anything is stored.
        { Daemon, [EntityFramework, Sqlite, Sockets, ReverseProxy, Terminal] },
        { Cli, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Sockets] },
    };

    [GeneratedRegex("<ProjectReference Include=\"(?<path>[^\"]+)\"(?<rest>[^>]*)/>")]
    private static partial Regex ProjectReference();

    [GeneratedRegex("<InternalsVisibleTo Include=\"(?<friend>[^\"]+)\"")]
    private static partial Regex Friend();

    [GeneratedRegex("<AssemblyName>(?<name>[^<]+)</AssemblyName>")]
    private static partial Regex DeclaredAssemblyName();

    [GeneratedRegex("&gt;src/")]
    private static partial Regex WrittenException();

    private static IEnumerable<string> References(string assembly) =>
        Assemblies[assembly].GetReferencedAssemblies().Select(reference => reference.Name!);

    /// <summary>The assemblies of ours that an assembly's compiled code really uses.</summary>
    private static IEnumerable<string> Uses(string assembly) => References(assembly).Where(Assemblies.ContainsKey);

    private static bool Matches(string reference, string prefix) =>
        reference == prefix || reference.StartsWith(prefix + ".", StringComparison.Ordinal);

    /// <summary>Who owns an assembly: the platform, a module, or nobody.</summary>
    private static string? Owner(string assembly)
    {
        if (assembly == Kernel)
        {
            return Platform;
        }

        var parts = assembly.Split('.');
        return parts.Length >= 3 && parts[0] == "SwitchBoard" && Owners.Contains(parts[1]) ? parts[1] : null;
    }

    /// <summary>What an owner shows everyone: its values, its ports, and the kernel.</summary>
    private static bool IsPublicFace(string assembly) =>
        assembly == Kernel
        || assembly.EndsWith(".Contracts", StringComparison.Ordinal)
        || assembly.EndsWith(".Abstractions", StringComparison.Ordinal);

    private static bool IsPrivate(string assembly) => Owner(assembly) is not null && !IsPublicFace(assembly);

    /// <summary>The name of the assembly a project builds: its own name, unless it says otherwise.</summary>
    private static string AssemblyOf(string project) =>
        DeclaredAssemblyName().Match(File.ReadAllText(Path.Combine(Root, project))) is { Success: true } named
            ? named.Groups["name"].Value
            : Path.GetFileNameWithoutExtension(project);

    private static List<string> ProjectFiles(params string[] directories) => directories
        .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*.csproj", SearchOption.AllDirectories))
        .Where(project => !BuildOutput.Any(part => project.Contains(part, StringComparison.Ordinal)))
        .Select(project => Path.GetRelativePath(Root, project).Replace(Path.DirectorySeparatorChar, '/'))
        .Order(StringComparer.Ordinal)
        .ToList();

    // Guards the checks below against passing vacuously: if the scan ever stopped seeing real dependencies,
    // every "must not reference" assertion would succeed without proving anything.
    [Fact]
    public void The_reference_scan_sees_the_dependencies_that_are_known_to_exist()
    {
        Assert.Contains(References(PlatformPersistence), reference => Matches(reference, EntityFramework));
        Assert.Contains(References(NetworkPersistence), reference => Matches(reference, EntityFramework));
        Assert.Contains(References(MachinePersistence), reference => Matches(reference, EntityFramework));
        Assert.Contains(Uses(Cli), reference => reference == NetworkContracts);
        Assert.Contains(References(Mihomo), reference => Matches(reference, Http));
        Assert.Contains(References(Mihomo), reference => Matches(reference, Sockets));
        Assert.Contains(References(Daemon), reference => Matches(reference, FastEndpoints));
        Assert.Contains(References(Daemon), reference => Matches(reference, Wolverine));
        Assert.Contains(References(MihomoEngineUi), reference => Matches(reference, ReverseProxy));
        Assert.Contains(References(MihomoEngineUi), reference => Matches(reference, AspNetCore));
        Assert.Contains(References(Composition), reference => Matches(reference, Wolverine));
        Assert.Contains(References(PlatformDomain), reference => Matches(reference, FunctionalExtensions));
        Assert.Contains(References(Cli), reference => Matches(reference, Terminal));
        Assert.Contains(Uses(Daemon), reference => reference == NetworkContracts);
        Assert.Contains(Uses(Daemon), reference => reference == Composition);
        Assert.Contains(Uses(Composition), reference => reference == NetworkApplication);
        Assert.Contains(Uses(NetworkApplication), reference => reference == NetworkInternal);
        Assert.Contains(Uses(NetworkApplication), reference => reference == PlatformAbstractions);
        Assert.Contains(Uses(PlatformDomain), reference => reference == Kernel);
        Assert.Contains(Uses(Composition), reference => reference == MachineApplication);
        Assert.Contains(Uses(Composition), reference => reference == MachinePersistence);
        Assert.Contains(Uses(MachineApplication), reference => reference == PlatformAbstractions);
        Assert.Contains(Uses(Composition), reference => reference == MachineMacOS);
        Assert.Contains(Uses(MachineMacOS), reference => reference == MachineInternal);
        Assert.Contains(Uses(Daemon), reference => reference == MachineAbstractions);
        Assert.Contains(Uses(Cli), reference => reference == MachineContracts);
        Assert.Contains(References(NetworkMacOS), reference => Matches(reference, Networking));

        Assert.Equal(["Machine", "Network", Platform], Owners.Order(StringComparer.Ordinal));
        Assert.True(Assemblies.Keys.Count(IsPrivate) >= 9, "The private assemblies were not recognised.");
    }

    // A project that is added is added to the table below on purpose, with what it may use.
    [Fact]
    public void Every_assembly_that_was_built_has_its_allowed_references_written_down()
    {
        var listed = AllowedSwitchBoardReferences.Select(row => (string)row[0]);

        Assert.Equal(Assemblies.Keys.Order(StringComparer.Ordinal), listed.Order(StringComparer.Ordinal));
    }

    [Theory]
    [MemberData(nameof(AllowedSwitchBoardReferences))]
    public void An_assembly_uses_only_what_it_is_allowed_to(string assembly, string[] allowed) =>
        Assert.Empty(Uses(assembly).Except(allowed));

    [Theory]
    [MemberData(nameof(ForbiddenTechnology))]
    public void An_assembly_stays_free_of_technology_that_belongs_elsewhere(string assembly, string[] forbidden)
    {
        var violations = References(assembly)
            .Where(reference => forbidden.Any(prefix => Matches(reference, prefix)))
            .ToList();

        Assert.Empty(violations);
    }

    // The rule the module design rests on, in the general form, so that it holds for a module that does not
    // exist yet: what is private to an owner is used by that owner's own assemblies and by composition.
    [Fact]
    public void What_is_private_to_an_owner_is_used_only_by_that_owner_and_by_composition()
    {
        var violations =
            from user in Assemblies.Keys
            from used in Uses(user)
            where IsPrivate(used) && Owner(user) != Owner(used) && user != Composition && !Exceptions.Contains((user, used))
            select $"{user} uses {used}";

        Assert.Empty(violations);

        // An exception that is no longer used is not kept.
        Assert.All(Exceptions, exception => Assert.Contains(exception.Private, Uses(exception.Program)));
    }

    // Modules are built on the platform. The platform knows none of them, so one can be added or taken away.
    [Fact]
    public void The_platform_uses_no_module()
    {
        var violations =
            from user in Assemblies.Keys
            where Owner(user) == Platform
            from used in Uses(user)
            where Owner(used) != Platform
            select $"{user} uses {used}";

        Assert.Empty(violations);
    }

    // What a public face names, everyone can reach. So it names nothing private, its own owner's included.
    [Fact]
    public void A_public_face_uses_nothing_private()
    {
        var violations =
            from face in Assemblies.Keys
            where IsPublicFace(face)
            from used in Uses(face)
            where !IsPublicFace(used)
            select $"{face} uses {used}";

        Assert.Empty(violations);
    }

    // A module's values cross every line: the HTTP API, the command line, another module. They are made of
    // the base library and of other values, and bring no package with them.
    [Fact]
    public void Contracts_are_values_and_bring_nothing_with_them()
    {
        var contracts = Assemblies.Keys.Where(name => name.EndsWith(".Contracts", StringComparison.Ordinal)).ToList();
        Assert.Equal(Owners.Length, contracts.Count);

        var violations =
            from assembly in contracts
            from reference in References(assembly)
            where !Matches(reference, "System") && !reference.EndsWith(".Contracts", StringComparison.Ordinal)
            select $"{assembly} uses {reference}";

        Assert.Empty(violations);
    }

    // The model does no I/O, not even as an interface: a port belongs to the owner's Internal project.
    [Fact]
    public void A_model_is_made_of_the_kernel_and_its_own_values_and_holds_no_port()
    {
        var models = Assemblies.Keys.Where(name => name.EndsWith(".Domain", StringComparison.Ordinal)).ToList();
        Assert.Equal(Owners.Length, models.Count);

        var violations =
            from model in models
            from reference in References(model)
            where !Matches(reference, "System") && reference != FunctionalExtensions && reference != Kernel && reference != $"SwitchBoard.{Owner(model)}.Contracts"
            select $"{model} uses {reference}";
        Assert.Empty(violations);

        var ports =
            from model in models
            from type in Assemblies[model].GetTypes()
            where type.IsInterface
            select type.FullName;
        Assert.Empty(ports);
    }

    // Every owner has the same shape, so that knowing one module is knowing the next: values, a private
    // project for its ports, a model, and handlers with the one class composition calls.
    [Fact]
    public void Every_owner_has_the_same_shape_and_composition_names_it()
    {
        var composition = File.ReadAllText(Path.Combine(Root, "src", "composition", "SwitchBoard.Composition", "SwitchBoardServiceCollectionExtensions.cs"));

        Assert.All(Owners, owner =>
        {
            Assert.All(new[] { "Contracts", "Internal", "Domain", "Application" }, role =>
                Assert.True(Assemblies.ContainsKey($"SwitchBoard.{owner}.{role}"), $"{owner} has no {role} project."));

            var module = Assemblies[$"SwitchBoard.{owner}.Application"].GetType($"SwitchBoard.{owner}.Application.{owner}Module");
            Assert.True(module is { IsPublic: true, IsAbstract: true, IsSealed: true }, $"{owner} has no public static {owner}Module.");
            Assert.NotNull(module.GetMethod("ConfigureMessaging", BindingFlags.Public | BindingFlags.Static));
            Assert.NotNull(module.GetMethod($"Add{owner}Module", BindingFlags.Public | BindingFlags.Static));

            // A module is part of SwitchBoard because composition names it, and for no other reason.
            Assert.Contains($"services.Add{owner}Module();", composition, StringComparison.Ordinal);
            Assert.Contains($"{owner}Module.ConfigureMessaging(options);", composition, StringComparison.Ordinal);
        });
    }

    // A reference to a private project stops at the project that makes it. Without that mark, whatever
    // references composition could name every private type of every module.
    [Fact]
    public void A_reference_to_a_private_project_never_passes_through()
    {
        var references = (
            from project in ProjectFiles("src", "tools")
            from Match reference in ProjectReference().Matches(File.ReadAllText(Path.Combine(Root, project)))
            select (Project: project, Target: Path.GetFileNameWithoutExtension(reference.Groups["path"].Value), Marks: reference.Groups["rest"].Value)).ToList();
        Assert.True(references.Count >= 40, "The project references were not found.");

        var passedOn = references
            .Where(reference => IsPrivate(reference.Target) && !reference.Marks.Contains("PrivateAssets=\"compile\"", StringComparison.Ordinal))
            .Select(reference => $"{reference.Project} references {reference.Target}");
        Assert.Empty(passedOn);

        // The mark is for private projects only. On a public face it would hide what everyone is meant to see.
        var hidden = references
            .Where(reference => !IsPrivate(reference.Target) && reference.Marks.Contains("PrivateAssets", StringComparison.Ordinal))
            .Select(reference => $"{reference.Project} references {reference.Target}");
        Assert.Empty(hidden);
    }

    // What is internal stays internal to its assembly. Only that assembly's own tests are shown it.
    [Fact]
    public void Only_tests_are_shown_what_is_internal()
    {
        var tests = ProjectFiles("tests").Select(project => Path.GetFileNameWithoutExtension(project)).ToList();
        var friends = (
            from project in ProjectFiles("src", "tools")
            from Match friend in Friend().Matches(File.ReadAllText(Path.Combine(Root, project)))
            select (Project: project, Friend: friend.Groups["friend"].Value)).ToList();
        Assert.True(friends.Count >= 6, "The friend declarations were not found.");

        Assert.All(friends, friend => Assert.True(
            tests.Contains(friend.Friend),
            $"{friend.Project} shows its internals to {friend.Friend}, which is not a test project."));
    }

    // The build stops a project file that crosses a line, before anything compiles. That is switched on for
    // every project by one file, and nothing switches it off or adds an exception of its own.
    [Fact]
    public void The_build_checks_the_boundaries_for_every_project()
    {
        var targets = File.ReadAllText(Path.Combine(Root, "Directory.Build.targets"));
        Assert.Contains("<Target Name=\"CheckModuleBoundaries\" BeforeTargets=\"BeforeBuild\">", targets, StringComparison.Ordinal);
        // An exception names both ends by their place, so that neither can be stood in for by a namesake.
        Assert.All(Exceptions, exception => Assert.Contains(
            $";src/executables/{exception.Program}/&gt;src/modules/{Owner(exception.Private)}/{exception.Private}/{exception.Private}.csproj;",
            targets,
            StringComparison.Ordinal));
        Assert.Equal(Exceptions.Length, WrittenException().Count(targets));

        // What the rules go by is worked out inside the target, where nothing given on the command line can
        // stand in for it. Nothing about them is decided while the project is only being read.
        var beforeTheTarget = targets[..targets.IndexOf("<Target Name=\"CheckModuleBoundaries\"", StringComparison.Ordinal)];
        Assert.DoesNotContain("<PropertyGroup", beforeTheTarget, StringComparison.Ordinal);
        Assert.DoesNotContain("$(IsTestProject)", targets, StringComparison.Ordinal);

        // A file of options that the build engine reads by itself could switch the check off for every project.
        var optionFiles = new[] { ".", "src", "tests", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*.rsp", directory == "." ? SearchOption.TopDirectoryOnly : SearchOption.AllDirectories))
            .Where(file => !BuildOutput.Any(part => file.Contains(part, StringComparison.Ordinal)));
        Assert.Empty(optionFiles);

        // No project takes itself out of the check, by name or by not importing the file that holds it, and
        // none brings a step of its own into the build, where a reference could be added unseen.
        string[] waysOut = ["CheckModuleBoundaries", "_Boundary", "ImportDirectoryBuild", "DirectoryBuildTargetsPath", "DirectoryBuildPropsPath", "<Target ", "<Import ", "<UsingTask "];
        var projects = ProjectFiles("src", "tests", "tools");
        Assert.All(projects, project =>
        {
            var text = File.ReadAllText(Path.Combine(Root, project));
            Assert.All(waysOut, way => Assert.DoesNotContain(way, text, StringComparison.Ordinal));
        });
        Assert.All(waysOut.Skip(2), way => Assert.DoesNotContain(way, File.ReadAllText(Path.Combine(Root, "Directory.Build.props")), StringComparison.Ordinal));
        Assert.All(new[] { "src", "tests", "tools" }, directory =>
            Assert.Empty(Directory.EnumerateFiles(Path.Combine(Root, directory), "Directory.Build.*", SearchOption.AllDirectories)));

        // What a project is goes by where it is. Only a project under tests says it is a test, and all of them do.
        Assert.All(projects, project =>
        {
            var underTests = project.StartsWith("tests/", StringComparison.Ordinal);
            var saysSo = File.ReadAllText(Path.Combine(Root, project)).Contains("<IsTestProject>true</IsTestProject>", StringComparison.Ordinal);
            Assert.True(underTests == saysSo, $"{project} {(underTests ? "is under tests and does not say it is a test" : "says it is a test and is not under tests")}.");
        });

        // Our own assemblies are referenced as projects, which is what the check reads. A reference to a built
        // file would go round it, and so would compiling another project's source files as one's own: that
        // leaves no reference at all, here or in what is compiled.
        Assert.All(projects, project =>
        {
            var text = File.ReadAllText(Path.Combine(Root, project));
            Assert.DoesNotContain("<Reference ", text, StringComparison.Ordinal);
            Assert.DoesNotContain("HintPath", text, StringComparison.Ordinal);
            Assert.DoesNotContain("<Compile ", text, StringComparison.Ordinal);
        });
    }

    // A test may reference what is private, so its own references are held to its place: the tests of an owner
    // use that owner and the public faces, and nothing private to anyone else. The tests of a program and the
    // tests of the whole stand outside every owner and may put a fake behind any port.
    [Fact]
    public void The_tests_of_an_owner_use_that_owner_and_the_public_faces()
    {
        var owned = ProjectFiles("tests").Where(test => test.StartsWith("tests/platform/", StringComparison.Ordinal) || test.StartsWith("tests/modules/", StringComparison.Ordinal)).ToList();
        Assert.True(owned.Count >= 3, "The owners' test projects were not found.");

        var violations =
            from test in owned
            let owner = test.Split('/')[1] == "platform" ? Platform : test.Split('/')[2]
            from Match reference in ProjectReference().Matches(File.ReadAllText(Path.Combine(Root, test)))
            let target = Path.GetFileNameWithoutExtension(reference.Groups["path"].Value)
            where !IsPublicFace(target) && Owner(target) != owner
            select $"{test} references {target}";

        Assert.Empty(violations);
    }

    // The two programs may reference composition, so what composition shows them is all they can reach of the
    // modules beyond the public faces. It shows one method. A second would be a way to hand a program something
    // private behind a type the compiler does let it name.
    [Fact]
    public void Composition_shows_the_programs_one_method_and_nothing_else()
    {
        var shown = Assemblies[Composition].GetExportedTypes()
            .Where(type => type.Namespace?.StartsWith("Internal.Generated", StringComparison.Ordinal) != true)
            .ToList();

        var only = Assert.Single(shown);
        Assert.Equal("SwitchBoard.Composition.SwitchBoardServiceCollectionExtensions", only.FullName);
        Assert.Equal(
            ["AddSwitchBoard"],
            only.GetMembers(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly).Select(member => member.Name));
    }

    // Results are checked by an analyzer in every project that can use one: those that reference the kernel,
    // where Result and Error come from. It takes part in the build only, so a lock file is where it shows. It
    // reaches nothing else: not a test, not a tool, not what a root program is built from.
    [Fact]
    public void Results_are_checked_by_the_analyzer_wherever_one_is_used()
    {
        const string Analyzer = "CSharpFunctionalExtensions.Analyzers";
        var targets = File.ReadAllText(Path.Combine(Root, "Directory.Build.targets"));
        Assert.Contains($"<PackageReference Include=\"{Analyzer}\" PrivateAssets=\"all\" />", targets, StringComparison.Ordinal);

        // The analyzer follows a project's own reference to the kernel. A project that used a result through
        // someone else's reference would go unchecked, so what was compiled is asked as well: every assembly
        // that uses the kernel or the results library comes from a project that carries the analyzer.
        var unguarded =
            from assembly in Assemblies.Keys
            where References(assembly).Any(reference => reference == Kernel || reference == FunctionalExtensions)
            let project = ProjectFiles("src", "tools").Single(file => AssemblyOf(file) == assembly)
            where !File.ReadAllText(Path.Combine(Root, Path.GetDirectoryName(project)!, "packages.lock.json")).Contains($"\"{Analyzer}\"", StringComparison.Ordinal)
            select $"{assembly} uses a result and is not checked";
        Assert.Empty(unguarded);

        bool ReferencesKernel(string project) =>
            Path.GetFileNameWithoutExtension(project) == Kernel
            || ProjectReference().Matches(File.ReadAllText(Path.Combine(Root, project))).Any(reference => Path.GetFileNameWithoutExtension(reference.Groups["path"].Value) == Kernel);

        var product = ProjectFiles("src", "tools");
        Assert.True(product.Count(ReferencesKernel) >= 14, "The projects that reference the kernel were not found.");
        Assert.All(product, project =>
        {
            var locked = File.ReadAllText(Path.Combine(Root, Path.GetDirectoryName(project)!, "packages.lock.json"));
            Assert.True(
                ReferencesKernel(project) == locked.Contains($"\"{Analyzer}\"", StringComparison.Ordinal),
                $"{project} {(ReferencesKernel(project) ? "can use results and is not checked" : "carries the analyzer without referencing the kernel")}.");
        });

        Assert.All(ProjectFiles("tests"), project => Assert.DoesNotContain(
            $"\"{Analyzer}\"",
            File.ReadAllText(Path.Combine(Root, Path.GetDirectoryName(project)!, "packages.lock.json")),
            StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: nothing on the unprivileged side starts another process. That rules out shelling out
    // to sudo, launchctl, or the engine binary from code that parses requests; privileged actions belong to the
    // broker, behind its own boundary.
    [Fact]
    public void No_assembly_can_start_a_process()
    {
        var violations = Assemblies.Keys
            .Where(assembly => References(assembly).Any(reference => Matches(reference, "System.Diagnostics.Process")))
            .ToList();

        Assert.Empty(violations);
    }

    // SECURITY INVARIANT: nothing the machine module reads is sent anywhere. What it reads is a map of this Mac's
    // weaknesses, so no assembly of the module can open a connection, make a request, or so much as name an
    // address: none of them references any part of the networking library. A feature of the module that needs
    // something fetched asks the network module for it, by a message.
    [Fact]
    public void Nothing_of_the_machine_module_can_reach_the_network()
    {
        var machine = Assemblies.Keys.Where(assembly => Owner(assembly) == "Machine").ToList();
        Assert.Equal(7, machine.Count);

        var violations =
            from assembly in machine
            from reference in References(assembly)
            where Matches(reference, Networking)
            select $"{assembly} uses {reference}";

        Assert.Empty(violations);
    }

    // SECURITY INVARIANT: no compiler ships with the hosts. The handler pipeline is generated ahead of time, so
    // the package graph of everything that is deployed must contain neither Roslyn nor the runtime compiler.
    [Theory]
    [InlineData("src/executables/SwitchBoard.Daemon")]
    [InlineData("src/executables/SwitchBoard.Cli")]
    public void No_host_ships_a_compiler(string project)
    {
        var lockFile = File.ReadAllText(Path.Combine(Root, project, "packages.lock.json"));

        Assert.Contains("\"WolverineFx\"", lockFile, StringComparison.Ordinal);
        Assert.DoesNotContain("Microsoft.CodeAnalysis", lockFile, StringComparison.Ordinal);
        Assert.DoesNotContain("RuntimeCompil", lockFile, StringComparison.Ordinal);
    }

    // The source is laid out by who owns a project and by what a project is. A person can see the lines from
    // the folders: what every program shares, the platform, each module, what wires them, what can be started,
    // and what runs as root.
    [Fact]
    public void The_source_is_laid_out_by_owner_and_the_solution_lists_every_project()
    {
        Assert.Equal(
            ["composition", "executables", "executables-rootful", "foundation", "modules", "platform"],
            Directory.GetDirectories(Path.Combine(Root, "src")).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        var projects = ProjectFiles("src");
        Assert.All(projects, project =>
        {
            // src/<group>/<Project>/<Project>.csproj, or src/modules/<Module>/<Project>/<Project>.csproj, and nowhere else.
            var parts = project.Split('/');
            var group = parts[1];
            var name = parts[^2];
            Assert.True(parts.Length == (group == "modules" ? 5 : 4) && parts[^1] == name + ".csproj", $"{project} is not where a project of '{group}' belongs.");

            var text = File.ReadAllText(Path.Combine(Root, project));
            var canBeStarted = text.Contains("<OutputType>Exe</OutputType>", StringComparison.Ordinal) || text.Contains("Sdk=\"Microsoft.NET.Sdk.Web\"", StringComparison.Ordinal);
            Assert.True(canBeStarted == group is "executables" or "executables-rootful", $"{project} is in the wrong group for a project that {(canBeStarted ? "can" : "cannot")} be started.");

            var runsAsRoot = text.Contains("<RunsAsRoot>true</RunsAsRoot>", StringComparison.Ordinal);
            Assert.True(runsAsRoot == (group == "executables-rootful"), $"{project} is in the wrong group for a project that {(runsAsRoot ? "runs" : "does not run")} as root.");

            // A project is named for its owner, so that its name alone says whose it is.
            var named = group switch
            {
                "platform" => name == Kernel || name.StartsWith("SwitchBoard.Platform.", StringComparison.Ordinal),
                "modules" => name.StartsWith($"SwitchBoard.{parts[2]}.", StringComparison.Ordinal),
                _ => Owner(name) is null,
            };
            Assert.True(named, $"{project} is not named for where it is.");
        });

        string[] Names(string group) => [.. projects.Where(project => project.StartsWith($"src/{group}/", StringComparison.Ordinal)).Select(project => project.Split('/')[^2])];
        Assert.Equal(["SwitchBoard.Cli", "SwitchBoard.Daemon", "SwitchBoard.WebGateway"], Names("executables"));
        Assert.Equal(["SwitchBoard.Installer"], Names("executables-rootful"));
        Assert.Equal(["SwitchBoard.Composition"], Names("composition"));
        Assert.Equal(
            Owners.Where(owner => owner != Platform).Order(StringComparer.Ordinal),
            Directory.GetDirectories(Path.Combine(Root, "src", "modules")).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        // Tests sit where the thing they test sits: tests/<group>/..., and the tests of the whole at the top.
        var tests = ProjectFiles("tests");
        Assert.All(tests, test =>
        {
            var parts = test.Split('/');
            Assert.True(parts[^2].EndsWith(".Tests", StringComparison.Ordinal) && parts[^1] == parts[^2] + ".csproj", $"{test} is not a test project in its own folder.");
            Assert.True(
                parts.Length == 3 || Directory.Exists(Path.Combine([Root, "src", .. parts[1..^2]])),
                $"{test} is in a folder that mirrors nothing under src.");
        });

        var solution = File.ReadAllText(Path.Combine(Root, "SwitchBoard.slnx"));
        Assert.All(projects.Concat(tests).Concat(ProjectFiles("tools")), project =>
            Assert.Contains($"<Project Path=\"{project}\" />", solution, StringComparison.Ordinal));
    }

    // Warnings are errors in this service. That only holds while nothing switches a warning off, so no project
    // file may relax it, no hand-written source may silence one, and no analyzer setting may turn a rule down.
    // Code that a tool generates is the exception: the migrations and the handler pipeline carry the pragmas
    // their generators write.
    [Fact]
    public void Warnings_are_errors_and_nothing_switches_one_off()
    {
        var build = File.ReadAllText(Path.Combine(Root, "Directory.Build.props"));
        Assert.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", build, StringComparison.Ordinal);
        Assert.Contains("<MSBuildTreatWarningsAsErrors>true</MSBuildTreatWarningsAsErrors>", build, StringComparison.Ordinal);
        Assert.Contains("<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>", build, StringComparison.Ordinal);

        string[] relaxations =
        [
            "NoWarn", "WarningsNotAsErrors", "TreatWarningsAsErrors>false", "WarningLevel", "#pragma warning disable", "SuppressMessage", "#nullable disable",
            "severity = none", "severity = silent", "severity = suggestion",
        ];
        string[] generated = [$"{Path.DirectorySeparatorChar}Migrations{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}Generated{Path.DirectorySeparatorChar}"];

        var files = new[] { "src", "tests", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(Root, directory), "*", SearchOption.AllDirectories))
            .Concat(Directory.EnumerateFiles(Root, "Directory.*"))
            .Concat(Directory.EnumerateFiles(Root, ".*config"))
            .Where(file => Path.GetExtension(file) is ".cs" or ".csproj" or ".props" or ".targets" or ".editorconfig" or ".globalconfig")
            .Where(file => !BuildOutput.Concat(generated).Any(part => file.Contains(part, StringComparison.Ordinal)))
            .Where(file => Path.GetFileName(file) != "ArchitectureTests.cs")
            .ToList();
        Assert.True(files.Count > 150, "The source files were not found.");

        var violations =
            from file in files
            let text = File.ReadAllText(file)
            from relaxation in relaxations
            where text.Contains(relaxation, StringComparison.Ordinal)
            select $"{Path.GetRelativePath(Root, file)} contains '{relaxation}'";

        Assert.Empty(violations);
    }

    [Fact]
    public void Only_the_mihomo_assembly_knows_the_engines_wire_format()
    {
        var payloadTypes = Assemblies[Mihomo].GetTypes()
            .Where(type => type.Namespace == "SwitchBoard.Network.Mihomo.Payloads")
            .ToList();

        Assert.NotEmpty(payloadTypes);
        Assert.All(payloadTypes, type => Assert.False(type.IsVisible, $"{type.FullName} is visible outside the anti-corruption layer."));
    }

    // Endpoints are transport: they are handed the bus and speak in the modules' contracts. They never touch
    // a handler, a store, an adapter, a model, or the wiring.
    [Fact]
    public void Endpoints_depend_only_on_the_bus_and_the_contracts()
    {
        var endpointTypes = Assemblies[Daemon].GetTypes()
            .Where(type => type.Namespace?.StartsWith("SwitchBoard.Daemon.Endpoints", StringComparison.Ordinal) == true)
            .ToList();
        Assert.NotEmpty(endpointTypes);

        const BindingFlags All = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        var violations =
            from type in endpointTypes
            from used in type.GetConstructors(All).SelectMany(constructor => constructor.GetParameters()).Select(parameter => parameter.ParameterType)
                .Concat(type.GetFields(All).Select(field => field.FieldType))
                .Concat(type.GetProperties(All).Select(property => property.PropertyType))
            from leaf in Flatten(used)
            let assembly = leaf.Assembly.GetName().Name!
            where IsPrivate(assembly) || assembly == Composition
            select $"{type.FullName} uses {leaf.FullName}";

        Assert.Empty(violations);
    }

    // Messaging is a first-class principle: every request a host can send has exactly one handler, and that
    // handler answers with exactly the result the request promises. A mismatch here would otherwise only show
    // up when the message is first sent.
    [Fact]
    public void Every_request_has_exactly_one_handler_that_answers_with_the_promised_result()
    {
        var requests = RequestTypes().ToList();
        Assert.True(requests.Count >= 8, "The request types were not discovered.");

        Assert.All(requests, request =>
        {
            var handler = Assert.Single(HandlerMethods(), method => method.GetParameters()[0].ParameterType == request.Type);
            var promised = typeof(Result<,>).MakeGenericType(request.Response, typeof(Error));

            Assert.True(
                Answer(handler) == promised,
                $"{handler.DeclaringType!.Name} answers {Answer(handler)}, but {request.Type.Name} promises {promised}.");

            // A request is handled by the owner whose contracts declare it.
            Assert.Equal(Owner(request.Type.Assembly.GetName().Name!), Owner(handler.DeclaringType!.Assembly.GetName().Name!));
        });
    }

    // SECURITY INVARIANT: the audit middleware can only record what really happened if the handler reports it,
    // so every handler of a control command, in whichever module, must take the trace.
    [Fact]
    public void Every_control_command_handler_takes_the_audit_trace()
    {
        var controlHandlers = HandlerMethods()
            .Where(method => typeof(IControlCommand).IsAssignableFrom(method.GetParameters()[0].ParameterType))
            .ToList();
        var controlCommands = RequestTypes().Select(request => request.Type).Where(type => typeof(IControlCommand).IsAssignableFrom(type)).ToList();

        Assert.Equal(9, controlCommands.Count);
        Assert.Equal(controlCommands.Count, controlHandlers.Count);
        Assert.All(controlHandlers, handler => Assert.Contains(
            handler.GetParameters(),
            parameter => parameter.ParameterType == typeof(ControlActionTrace)));
    }

    [Fact]
    public void Every_control_command_is_a_command_and_no_query_is_one()
    {
        Assert.All(RequestTypes(), request =>
        {
            var isControl = typeof(IControlCommand).IsAssignableFrom(request.Type);
            var isCommand = Implements(request.Type, typeof(ICommand<>));
            var isQuery = Implements(request.Type, typeof(IQuery<>));

            Assert.True(isCommand ^ isQuery, $"{request.Type.Name} must be exactly one of command or query.");
            Assert.True(isControl == isCommand, $"{request.Type.Name}: commands are audited and queries are not.");
        });
    }

    /// <summary>Every request any owner declares, with what it promises to answer.</summary>
    private static IEnumerable<(Type Type, Type Response)> RequestTypes() =>
        from assembly in Assemblies
        where assembly.Key.EndsWith(".Contracts", StringComparison.Ordinal)
        from type in assembly.Value.GetTypes()
        where type is { IsClass: true, IsAbstract: false }
        from contract in type.GetInterfaces()
        where contract.IsGenericType && contract.GetGenericTypeDefinition() == typeof(IRequest<>)
        select (type, contract.GetGenericArguments()[0]);

    /// <summary>Every handler method of every owner.</summary>
    private static IEnumerable<MethodInfo> HandlerMethods() =>
        from assembly in Assemblies
        where assembly.Key.EndsWith(".Application", StringComparison.Ordinal)
        from type in assembly.Value.GetTypes()
        where type.IsPublic && type.Name.EndsWith("Handler", StringComparison.Ordinal)
        from method in type.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)
        where method.Name == "Handle"
        select method;

    /// <summary>What a handler answers a request with: its return value, or the first item when it also returns events.</summary>
    private static Type Answer(MethodInfo handler)
    {
        var returned = handler.ReturnType;
        if (returned.IsGenericType && returned.GetGenericTypeDefinition() == typeof(Task<>))
        {
            returned = returned.GetGenericArguments()[0];
        }

        return returned.IsGenericType && returned.FullName!.StartsWith("System.ValueTuple", StringComparison.Ordinal)
            ? returned.GetGenericArguments()[0]
            : returned;
    }

    private static bool Implements(Type type, Type openGeneric) =>
        type.GetInterfaces().Any(contract => contract.IsGenericType && contract.GetGenericTypeDefinition() == openGeneric);

    private static IEnumerable<Type> Flatten(Type type)
    {
        if (type.HasElementType)
        {
            return Flatten(type.GetElementType()!);
        }

        return type.IsGenericType ? type.GetGenericArguments().SelectMany(Flatten).Prepend(type) : [type];
    }
}
