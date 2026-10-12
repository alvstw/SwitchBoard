namespace SwitchBoard.Platform.Abstractions.Storage;

public sealed class StorageOptions
{
    public const string SectionName = "Storage";

    private bool _startedWithoutStore;

    // SECURITY INVARIANT: only program code can say it has no store. Configuration cannot set this state.
    /// <summary>False when the program was started without a store: resolving one is then a defect.</summary>
    public bool Available => !_startedWithoutStore;

    /// <summary>Restricts a program started without a store; no configuration value calls this.</summary>
    public void StartWithoutStore() => _startedWithoutStore = true;

    /// <summary>
    /// Directory that holds SwitchBoard's database. Defaults to the <c>SWITCHBOARD_DATA_DIR</c> environment
    /// variable and then to the per-user application data directory.
    /// </summary>
    public string? DataDirectory { get; set; }
}
