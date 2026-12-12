using System.Text.Json.Serialization;

namespace SwitchBoard.Transport;

/// <summary>
/// Source-generated System.Text.Json serializer context for Native AOT IPC frames.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(IpcRequestFrame))]
[JsonSerializable(typeof(IpcResponseFrame))]
[JsonSerializable(typeof(IpcErrorDto))]
public sealed partial class IpcJsonContext : JsonSerializerContext;
