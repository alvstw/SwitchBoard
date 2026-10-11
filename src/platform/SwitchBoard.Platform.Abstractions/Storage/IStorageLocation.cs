namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>Where SwitchBoard keeps its records, as a program that hosts the modules sees it.</summary>
public interface IStorageLocation
{
    string DataDirectory { get; }

    string DatabasePath { get; }

    /// <summary>Creates the data directory if it is missing and restricts it to its owner.</summary>
    void EnsureProtectedDirectory();
}
