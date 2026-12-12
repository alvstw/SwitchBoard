using System.Text.Json.Serialization;

namespace SwitchBoard.Root.MacOS.SystemProxy;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true,
    AllowDuplicateProperties = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    MaxDepth = 8)]
[JsonSerializable(typeof(SystemProxyJournal))]
internal sealed partial class SystemProxyJournalJsonContext : JsonSerializerContext;
