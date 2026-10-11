using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;

namespace SwitchBoard.WebGateway;

/// <summary>What the gateway itself writes as JSON, described at build time: the answer when the daemon gives none.</summary>
[JsonSerializable(typeof(ProblemDetails))]
internal sealed partial class GatewayJson : JsonSerializerContext;
