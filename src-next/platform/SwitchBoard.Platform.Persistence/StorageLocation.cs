using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

public sealed record StorageLocation(string StoreFilePath) : IStorageLocation;
