namespace SwitchBoard.WebGateway.Logging;

/// <summary>
/// How much of its own log the gateway keeps: a file is rolled when it reaches a size, a fixed number of
/// files is kept, and a rolled file past an age is deleted. The three together are the cap.
/// </summary>
/// <param name="FileBytes">The size no file of the log goes past.</param>
/// <param name="Files">How many files there are at most, the one being written among them.</param>
/// <param name="Age">How old a rolled file may become.</param>
internal sealed record LogLimits(long FileBytes, int Files, TimeSpan Age)
{
    public const int DefaultFileMegabytes = 10;
    public const int DefaultFiles = 5;
    public const int DefaultDays = 30;

    public static LogLimits Default { get; } = Of(DefaultFileMegabytes, DefaultFiles, DefaultDays);

    public static LogLimits Of(int fileMegabytes, int files, int days) => new(fileMegabytes * 1024L * 1024L, files, TimeSpan.FromDays(days));

    /// <summary>The most the whole log can take on disk.</summary>
    public long MostBytes => FileBytes * Files;
}
