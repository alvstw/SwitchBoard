using System.Reflection;
using CSharpFunctionalExtensions;
using SwitchBoard.Application;
using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Cli;
using SwitchBoard.CodeGen;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Shared.Access;
using SwitchBoard.Engine.Mihomo;
using SwitchBoard.Engine.Mihomo.WebUi;
using SwitchBoard.Persistence;
using SwitchBoard.Shared.Domain;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Enforces the boundaries drawn in local/design/architecture.md. An assembly reference appears in metadata only
/// when code actually uses it, so these checks see real dependencies rather than project file intent.
/// </summary>
public sealed class ArchitectureTests
{
    private const string Shared = "SwitchBoard.Shared";
    private const string DomainShared = "SwitchBoard.Domain.Shared";
    private const string Domain = "SwitchBoard.Domain";
    private const string Contracts = "SwitchBoard.Application.Contracts";
    private const string Application = "SwitchBoard.Application";
    private const string Persistence = "SwitchBoard.Persistence";
    private const string Mihomo = "SwitchBoard.Engine.Mihomo";
    private const string MihomoEngineUi = "SwitchBoard.Engine.Mihomo.WebUi";
    private const string Daemon = "SwitchBoard.Daemon";
    private const string Cli = "switchboard";

    private const string EntityFramework = "Microsoft.EntityFrameworkCore";
    private const string Sqlite = "Microsoft.Data.Sqlite";
    private const string AspNetCore = "Microsoft.AspNetCore";
    private const string FastEndpoints = "FastEndpoints";
    private const string Http = "System.Net.Http";
    private const string Sockets = "System.Net.Sockets";
    private const string Extensions = "Microsoft.Extensions";
    private const string Wolverine = "Wolverine";
    private const string JasperFx = "JasperFx";
    private const string FunctionalExtensions = "CSharpFunctionalExtensions";
    private const string ReverseProxy = "Yarp";

    private static readonly Dictionary<string, Assembly> Assemblies = new()
    {
        [Shared] = typeof(AggregateRoot<>).Assembly,
        [DomainShared] = typeof(AccessPermissions).Assembly,
        [Domain] = typeof(AccessToken).Assembly,
        [Contracts] = typeof(IssueAccessToken).Assembly,
        [Application] = typeof(ApplicationServiceCollectionExtensions).Assembly,
        [Persistence] = typeof(SwitchBoardDbContext).Assembly,
        [Mihomo] = typeof(MihomoOptions).Assembly,
        [MihomoEngineUi] = typeof(EngineUiOptions).Assembly,
        [Daemon] = typeof(DaemonOptions).Assembly,
        [Cli] = typeof(SwitchBoardCli).Assembly,
    };

    /// <summary>Which SwitchBoard assemblies each assembly may use. Anything not listed is a boundary violation.</summary>
    public static TheoryData<string, string[]> AllowedSwitchBoardReferences => new()
    {
        { Shared, [] },
        { DomainShared, [] },
        { Domain, [Shared, DomainShared] },
        { Contracts, [DomainShared] },
        { Application, [Shared, DomainShared, Domain, Contracts] },
        { Persistence, [Shared, DomainShared, Domain] },
        { Mihomo, [Shared, DomainShared, Domain] },
        { MihomoEngineUi, [Shared, DomainShared, Domain, Mihomo] },
        { Daemon, [Shared, DomainShared, Contracts, Application, Persistence, Mihomo, MihomoEngineUi] },
        { Cli, [Shared, DomainShared, Contracts, Application, Persistence, Mihomo] },
    };

    /// <summary>Technology each assembly must stay free of.</summary>
    public static TheoryData<string, string[]> ForbiddenTechnology => new()
    {
        { Shared, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx] },
        { DomainShared, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions] },
        { Domain, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx] },
        { Contracts, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets, Extensions, Wolverine, JasperFx, FunctionalExtensions] },
        { Application, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Http, Sockets] },
        { Persistence, [AspNetCore, FastEndpoints, Http, Sockets, Wolverine, JasperFx] },
        { Mihomo, [EntityFramework, Sqlite, AspNetCore, FastEndpoints, Wolverine, JasperFx, ReverseProxy] },

        // The one adapter that has to listen for a browser and relay the engine's own protocol.
        { MihomoEngineUi, [EntityFramework, Sqlite, FastEndpoints, Wolverine, JasperFx, Sockets] },
        { Daemon, [Sockets, ReverseProxy] },
        { Cli, [AspNetCore, FastEndpoints, Sockets] },
    };

    private static IEnumerable<string> References(string assembly) =>
        Assemblies[assembly].GetReferencedAssemblies().Select(reference => reference.Name!);

    private static bool Matches(string reference, string prefix) =>
        reference == prefix || reference.StartsWith(prefix + ".", StringComparison.Ordinal);

    // Guards the checks below against passing vacuously: if the scan ever stopped seeing real dependencies,
    // every "must not reference" assertion would succeed without proving anything.
    [Fact]
    public void The_reference_scan_sees_the_dependencies_that_are_known_to_exist()
    {
        Assert.Contains(References(Persistence), reference => Matches(reference, EntityFramework));
        Assert.Contains(References(Mihomo), reference => Matches(reference, Http));
        Assert.Contains(References(Mihomo), reference => Matches(reference, Sockets));
        Assert.Contains(References(Daemon), reference => Matches(reference, FastEndpoints));
        Assert.Contains(References(Daemon), reference => Matches(reference, Wolverine));
        Assert.Contains(References(MihomoEngineUi), reference => Matches(reference, ReverseProxy));
        Assert.Contains(References(MihomoEngineUi), reference => Matches(reference, AspNetCore));
        Assert.Contains(References(Application), reference => Matches(reference, Wolverine));
        Assert.Contains(References(Domain), reference => Matches(reference, FunctionalExtensions));
        Assert.Contains(References(Daemon), reference => reference == Contracts);
        Assert.Contains(References(Application), reference => reference == Domain);
        Assert.Contains(References(Domain), reference => reference == Shared);
    }

    [Theory]
    [MemberData(nameof(AllowedSwitchBoardReferences))]
    public void An_assembly_uses_only_the_layers_it_is_allowed_to(string assembly, string[] allowed)
    {
        var used = References(assembly)
            .Where(reference => Assemblies.ContainsKey(reference))
            .ToList();

        Assert.Empty(used.Except(allowed));
    }

    [Theory]
    [MemberData(nameof(ForbiddenTechnology))]
    public void An_assembly_stays_free_of_technology_that_belongs_elsewhere(string assembly, string[] forbidden)
    {
        var violations = References(assembly)
            .Where(reference => forbidden.Any(prefix => Matches(reference, prefix)))
            .ToList();

        Assert.Empty(violations);
    }

    // SECURITY INVARIANT: nothing on the unprivileged side starts another process. That rules out shelling out
    // to sudo, launchctl, or the engine binary from code that parses requests; privileged actions belong to the
    // broker, behind its own boundary.
    [Fact]
    public void No_assembly_can_start_a_process()
    {
        var violations = Assemblies
            .Where(entry => References(entry.Key).Any(reference => Matches(reference, "System.Diagnostics.Process")))
            .Select(entry => entry.Key)
            .ToList();

        Assert.Empty(violations);
    }

    // SECURITY INVARIANT: no compiler ships with the hosts. The handler pipeline is generated ahead of time, so
    // the package graph of everything that is deployed must contain neither Roslyn nor the runtime compiler.
    [Theory]
    [InlineData("src/executables/SwitchBoard.Daemon")]
    [InlineData("src/executables/SwitchBoard.Cli")]
    public void No_host_ships_a_compiler(string project)
    {
        var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
        var lockFile = File.ReadAllText(Path.Combine(root, project, "packages.lock.json"));

        Assert.Contains("\"WolverineFx\"", lockFile, StringComparison.Ordinal);
        Assert.DoesNotContain("Microsoft.CodeAnalysis", lockFile, StringComparison.Ordinal);
        Assert.DoesNotContain("RuntimeCompil", lockFile, StringComparison.Ordinal);
    }

    // The solution is laid out by what a project is: domain, application, adapters, executables. Everything that
    // can be started is kept together in src/executables, and nothing that cannot be started is among them.
    [Fact]
    public void Executables_are_kept_together_and_the_solution_lists_every_project()
    {
        var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
        var source = Path.Combine(root, "src");
        string[] outputs = [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];

        Assert.Equal(
            ["adapters", "application", "domain", "executables"],
            Directory.GetDirectories(source).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        var projects = Directory.EnumerateFiles(source, "*.csproj", SearchOption.AllDirectories)
            .Where(project => !outputs.Any(part => project.Contains(part, StringComparison.Ordinal)))
            .Select(project => Path.GetRelativePath(root, project).Replace(Path.DirectorySeparatorChar, '/'))
            .Order(StringComparer.Ordinal)
            .ToList();

        Assert.All(projects, project =>
        {
            // src/<group>/<Project>/<Project>.csproj, and nowhere deeper or shallower.
            var parts = project.Split('/');
            Assert.True(parts.Length == 4 && parts[3] == parts[2] + ".csproj", $"{project} is not at src/<group>/<Project>/<Project>.csproj.");

            var text = File.ReadAllText(Path.Combine(root, project));
            var canBeStarted = text.Contains("<OutputType>Exe</OutputType>", StringComparison.Ordinal) || text.Contains("Sdk=\"Microsoft.NET.Sdk.Web\"", StringComparison.Ordinal);
            Assert.True(canBeStarted == (parts[1] == "executables"), $"{project} is in the wrong group for a project that {(canBeStarted ? "can" : "cannot")} be started.");
        });

        Assert.Equal(
            ["SwitchBoard.Cli", "SwitchBoard.Daemon", "SwitchBoard.Installer", "SwitchBoard.WebGateway"],
            projects.Where(project => project.StartsWith("src/executables/", StringComparison.Ordinal)).Select(project => project.Split('/')[2]));

        var solution = File.ReadAllText(Path.Combine(root, "SwitchBoard.slnx"));
        Assert.All(projects, project => Assert.Contains($"<Project Path=\"{project}\" />", solution, StringComparison.Ordinal));
        Assert.Contains("<Folder Name=\"/src/executables/\">", solution, StringComparison.Ordinal);
    }

    // Warnings are errors in this service. That only holds while nothing switches a warning off, so no project
    // file may relax it and no hand-written source may silence one. Code that a tool generates is the exception:
    // the migrations and the handler pipeline carry the pragmas their generators write.
    [Fact]
    public void Warnings_are_errors_and_nothing_switches_one_off()
    {
        var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
        var build = File.ReadAllText(Path.Combine(root, "Directory.Build.props"));
        Assert.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", build, StringComparison.Ordinal);
        Assert.Contains("<MSBuildTreatWarningsAsErrors>true</MSBuildTreatWarningsAsErrors>", build, StringComparison.Ordinal);
        Assert.Contains("<EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>", build, StringComparison.Ordinal);

        string[] relaxations = ["NoWarn", "WarningsNotAsErrors", "TreatWarningsAsErrors>false", "WarningLevel", "#pragma warning disable", "SuppressMessage", "#nullable disable"];
        string[] generated = [$"{Path.DirectorySeparatorChar}Migrations{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}Generated{Path.DirectorySeparatorChar}"];
        string[] outputs = [$"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"];

        var files = new[] { "src", "tests", "tools" }
            .SelectMany(directory => Directory.EnumerateFiles(Path.Combine(root, directory), "*", SearchOption.AllDirectories))
            .Concat(Directory.EnumerateFiles(root, "Directory.*.props"))
            .Where(file => Path.GetExtension(file) is ".cs" or ".csproj" or ".props" or ".targets")
            .Where(file => !outputs.Concat(generated).Any(part => file.Contains(part, StringComparison.Ordinal)))
            .Where(file => Path.GetFileName(file) != "ArchitectureTests.cs")
            .ToList();
        Assert.True(files.Count > 150, "The source files were not found.");

        var violations =
            from file in files
            let text = File.ReadAllText(file)
            from relaxation in relaxations
            where text.Contains(relaxation, StringComparison.Ordinal)
            select $"{Path.GetRelativePath(root, file)} contains '{relaxation}'";

        Assert.Empty(violations);
    }

    [Fact]
    public void Only_the_mihomo_assembly_knows_the_engines_wire_format()
    {
        var payloadTypes = Assemblies[Mihomo].GetTypes()
            .Where(type => type.Namespace == "SwitchBoard.Engine.Mihomo.Payloads")
            .ToList();

        Assert.NotEmpty(payloadTypes);
        Assert.All(payloadTypes, type => Assert.False(type.IsVisible, $"{type.FullName} is visible outside the anti-corruption layer."));
    }

    // Endpoints are transport: they are handed the bus and speak in application contracts. They never touch
    // handlers, the database, the engine adapter, or domain objects.
    [Fact]
    public void Endpoints_depend_only_on_the_bus_and_application_contracts()
    {
        string[] forbidden = [Domain, Application, Persistence, Mihomo];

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
            where forbidden.Contains(leaf.Assembly.GetName().Name)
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
        });
    }

    // SECURITY INVARIANT: the audit middleware can only record what really happened if the handler reports it,
    // so every handler of a control command must take the trace.
    [Fact]
    public void Every_control_command_handler_takes_the_audit_trace()
    {
        var controlHandlers = HandlerMethods()
            .Where(method => typeof(IControlCommand).IsAssignableFrom(method.GetParameters()[0].ParameterType))
            .ToList();
        var controlCommands = Assemblies[Contracts].GetTypes().Where(type => type.IsClass && typeof(IControlCommand).IsAssignableFrom(type)).ToList();

        Assert.Equal(5, controlCommands.Count);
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

    private static IEnumerable<(Type Type, Type Response)> RequestTypes() =>
        from type in Assemblies[Contracts].GetTypes()
        where type is { IsClass: true, IsAbstract: false }
        from contract in type.GetInterfaces()
        where contract.IsGenericType && contract.GetGenericTypeDefinition() == typeof(IRequest<>)
        select (type, contract.GetGenericArguments()[0]);

    private static IEnumerable<MethodInfo> HandlerMethods() =>
        from type in Assemblies[Application].GetTypes()
        where type.IsPublic && type.Name.EndsWith("Handler", StringComparison.Ordinal) && type.Namespace?.StartsWith("SwitchBoard.", StringComparison.Ordinal) == true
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
