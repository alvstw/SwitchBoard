using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SwitchBoard.Daemon.Tests;

internal static class Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    public static async Task<T> ReadAsync<T>(this HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<T>(Options)
        ?? throw new InvalidOperationException("The response body was empty.");

    public static JsonContent Body<T>(T value) => JsonContent.Create(value, options: Options);
}
