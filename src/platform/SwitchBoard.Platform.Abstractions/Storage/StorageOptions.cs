namespace SwitchBoard.Platform.Abstractions.Storage;

public sealed class StorageOptions
{
    public const string SectionName = "Storage";

    /// <summary>
    /// Directory that holds SwitchBoard's database. Defaults to the <c>SWITCHBOARD_DATA_DIR</c> environment
    /// variable and then to the per-user application data directory.
    /// </summary>
    public string? DataDirectory { get; set; }
}
