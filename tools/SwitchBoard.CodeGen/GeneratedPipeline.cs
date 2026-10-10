using JasperFx.CodeGeneration;
using JasperFx.CodeGeneration.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SwitchBoard.Application;
using SwitchBoard.Engine.Mihomo;
using SwitchBoard.Persistence;
using Wolverine;

namespace SwitchBoard.CodeGen;

/// <summary>
/// Produces the source code Wolverine weaves around each message handler. That code is committed under
/// <c>src/application/SwitchBoard.Application/Internal/Generated</c> and compiled into the application assembly, so the
/// hosts never generate or compile anything at runtime.
/// </summary>
public static class GeneratedPipeline
{
    /// <summary>Folder, relative to the repository root, that holds the committed generated code.</summary>
    public const string RelativeOutputPath = "src/application/SwitchBoard.Application/Internal/Generated";

    /// <summary>
    /// Writes the generated code for the application as every host composes it, replacing what is there.
    /// </summary>
    /// <remarks>
    /// Call this only from a process that does nothing else. It switches Wolverine into its code generation
    /// mode for the whole process, which is what makes it scan for handlers afresh instead of trusting the
    /// handler registry that an earlier generation compiled into the application assembly. Without that, a
    /// newly added handler class would be left out and the generated code would still look complete.
    /// </remarks>
    public static IReadOnlyList<string> Write(string outputPath)
    {
        DynamicCodeBuilder.WithinCodegenCommand = true;

        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { DisableDefaults = true });

        // The same composition the hosts use: the generated code depends on how services are registered.
        builder.Services.AddSwitchBoardApplication();
        builder.Services.AddSwitchBoardPersistence();
        builder.Services.AddMihomoEngine();
        builder.Services.ConfigureWolverine(options => options.CodeGeneration.GeneratedCodeOutputPath = outputPath);

        // The host is built but never started: generating source needs the handler graph, not a running bus.
        using var host = builder.Build();

        var collections = host.Services.GetServices<ICodeFileCollection>().ToArray();
        if (collections.Length == 0)
        {
            throw new InvalidOperationException("No code file collections are registered; the bus is not configured.");
        }

        var codeBuilder = new DynamicCodeBuilder(host.Services, collections)
        {
            ServiceVariableSource = host.Services.GetService<IServiceVariableSource>(),
        };

        var written = new List<string>();
        codeBuilder.DeleteAllGeneratedCode();
        codeBuilder.WriteGeneratedCode(written.Add);
        return written;
    }

    /// <summary>Finds the repository root by walking up from a starting directory to the solution file.</summary>
    public static string FindRepositoryRoot(string startDirectory)
    {
        for (var directory = new DirectoryInfo(startDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "SwitchBoard.slnx")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException($"SwitchBoard.slnx was not found above '{startDirectory}'.");
    }
}
