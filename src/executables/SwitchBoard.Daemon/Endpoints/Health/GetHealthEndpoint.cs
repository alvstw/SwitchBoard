using FastEndpoints;

namespace SwitchBoard.Daemon.Endpoints.Health;

public enum HealthStatus
{
    Healthy = 1,
}

public sealed record HealthResponse(HealthStatus Status);

/// <summary>Liveness of the daemon itself. It is the only anonymous endpoint and reveals nothing else.</summary>
public sealed class GetHealthEndpoint : EndpointWithoutRequest<HealthResponse>
{
    public override void Configure()
    {
        Get("/health");
        AllowAnonymous();
    }

    public override Task<HealthResponse> ExecuteAsync(CancellationToken ct) =>
        Task.FromResult(new HealthResponse(HealthStatus.Healthy));
}
