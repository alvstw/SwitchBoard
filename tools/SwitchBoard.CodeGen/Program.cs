using SwitchBoard.CodeGen;

// Regenerates the handler pipeline code. Run it after adding, removing, or changing a handler, a middleware, or
// a bus policy:
//
//   dotnet run --project tools/SwitchBoard.CodeGen
//
// With --output <directory> it writes there instead of into the repository, which is how the tests check that
// the committed code is current.
var root = GeneratedPipeline.FindRepositoryRoot(AppContext.BaseDirectory);
var outputPath = args is ["--output", var requested]
    ? Path.GetFullPath(requested)
    : Path.Combine(root, GeneratedPipeline.RelativeOutputPath);

foreach (var file in GeneratedPipeline.Write(outputPath))
{
    Console.WriteLine($"wrote {Path.GetRelativePath(outputPath, file)}");
}
