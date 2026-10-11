using System.Diagnostics;
using System.Reflection;
using SwitchBoard.CodeGen;

namespace SwitchBoard.Integration.Tests;

public sealed class GeneratedPipelineTests
{
    private static readonly string Root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
    private static readonly string Committed = Path.Combine(Root, GeneratedPipeline.RelativeOutputPath);

    // SECURITY INVARIANT: the handler pipeline is generated ahead of time and committed. If a handler, a
    // middleware, or a bus policy changes without regenerating, the committed code would no longer describe what
    // the modules are configured to do; this test fails first.
    [Fact]
    public async Task The_committed_pipeline_code_is_what_the_modules_generate_now()
    {
        var fresh = Directory.CreateTempSubdirectory("switchboard-codegen-").FullName;
        try
        {
            // Generation switches the bus into a process-wide mode, so it runs in a process of its own.
            await RunGeneratorAsync(fresh);

            var expected = Read(fresh);
            var actual = Read(Committed);

            Assert.NotEmpty(expected);
            Assert.True(
                expected.Keys.Order().SequenceEqual(actual.Keys.Order()),
                "The set of generated files changed. Run: dotnet run --project tools/SwitchBoard.CodeGen");
            Assert.All(expected, file => Assert.True(
                file.Value == actual[file.Key],
                $"{file.Key} is out of date. Run: dotnet run --project tools/SwitchBoard.CodeGen"));
        }
        finally
        {
            Directory.Delete(fresh, recursive: true);
        }
    }

    // In static mode the bus knows only the handler classes listed in the generated registry. A handler class
    // that exists in a module but not in the registry would compile, pass its own unit tests, and never run.
    // That is what would happen to every handler of a module that composition did not name, so the handlers
    // are looked for in every module that was built, not in the ones composition lists.
    [Fact]
    public void Every_handler_class_is_in_the_committed_registry_and_has_generated_code()
    {
        var registry = File.ReadAllText(Path.Combine(Committed, "WolverineHandlers", "GeneratedHandlerRegistry.cs"));
        var generatedFiles = Directory.EnumerateFiles(Path.Combine(Committed, "WolverineHandlers")).Select(Path.GetFileName).ToList();

        var modules = Directory.EnumerateFiles(AppContext.BaseDirectory, "SwitchBoard.*.Application.dll")
            .Select(file => Assembly.Load(new AssemblyName(Path.GetFileNameWithoutExtension(file))))
            .ToList();
        Assert.True(modules.Count >= 2, "The modules' handler assemblies were not found.");

        var handlers = modules.SelectMany(module => module.GetTypes())
            .Where(type => type.IsPublic && type.Name.EndsWith("Handler", StringComparison.Ordinal))
            .Where(type => type.GetMethods(BindingFlags.Public | BindingFlags.Static).Any(method => method.Name == "Handle"))
            .ToList();
        Assert.True(handlers.Count >= 14, "The handler classes were not discovered.");

        Assert.All(handlers, handler => Assert.True(
            registry.Contains($"typeof({handler.FullName})", StringComparison.Ordinal),
            $"{handler.Name} is not in the generated registry. Run: dotnet run --project tools/SwitchBoard.CodeGen"));

        var messages = handlers
            .SelectMany(handler => handler.GetMethods(BindingFlags.Public | BindingFlags.Static).Where(method => method.Name == "Handle"))
            .Select(method => method.GetParameters()[0].ParameterType.Name)
            .Distinct()
            .ToList();
        Assert.All(messages, message => Assert.Contains(
            generatedFiles,
            file => file!.StartsWith(message + "Handler", StringComparison.Ordinal)));
    }

    private static async Task RunGeneratorAsync(string outputPath)
    {
        // Run the generator from its own build output, where all of its dependencies are, in the configuration
        // this test assembly was built in. The project reference guarantees it has been built.
        var built = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
        var tool = Path.Combine(Root, "tools", "SwitchBoard.CodeGen", "bin", built.Parent!.Name, built.Name, "SwitchBoard.CodeGen.dll");
        Assert.True(File.Exists(tool), $"The generator was not found at {tool}.");

        var start = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(tool);
        start.ArgumentList.Add("--output");
        start.ArgumentList.Add(outputPath);

        using var process = Process.Start(start) ?? throw new InvalidOperationException("The generator did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();

        Assert.True(process.ExitCode == 0, $"The generator failed:\n{await output}\n{await error}");
    }

    private static Dictionary<string, string> Read(string directory) => Directory
        .EnumerateFiles(directory, "*.cs", SearchOption.AllDirectories)
        .ToDictionary(
            file => Path.GetRelativePath(directory, file),
            file => File.ReadAllText(file).ReplaceLineEndings("\n"));
}
