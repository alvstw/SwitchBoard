using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The trace a request is filed under is the daemon's own. Whatever a caller sends to choose it, or to have
/// something carried along with it, is not read.
/// </summary>
public sealed class TraceContextTests : IDisposable
{
    private const string CallersTrace = "0af7651916cd43dd8448eb211c80319c";
    private const string CallersSpan = "b7ad6b7169203331";

    private readonly RequestActivities _seen = new();
    private readonly DaemonFactory _factory = new();

    // Someone listens for the web host's activities, so every request has one whatever the log is doing. The
    // daemon makes one for its log; in a test run that hosts many daemons, another's log can stand in for this
    // one's, and a log that takes nothing asks for no activity.
    private readonly ActivityListener _listener = new()
    {
        ShouldListenTo = source => source.Name == "Microsoft.AspNetCore",
        Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
    };

    public TraceContextTests()
    {
        ActivitySource.AddActivityListener(_listener);
        _factory.Watchers.Add(services => services.AddSingleton<IStartupFilter>(_seen));
    }

    public void Dispose()
    {
        _factory.Dispose();
        _listener.Dispose();
    }

    private static HttpRequestMessage WithACallersTraceContext(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Add("traceparent", $"00-{CallersTrace}-{CallersSpan}-01");
        request.Headers.Add("tracestate", "callers=state");
        request.Headers.Add("baggage", "callers-key=callers-value");

        // The same three things under the names they had before the standard.
        request.Headers.Add("Request-Id", $"|{CallersTrace}.1.");
        request.Headers.Add("Correlation-Context", "older-key=older-value");
        return request;
    }

    // SECURITY INVARIANT: a caller never chooses the trace its request is filed under, with or without a token.
    [Theory]
    [InlineData(null)]
    [InlineData(AccessPermissions.Observe)]
    public async Task The_trace_of_a_request_is_the_daemons_own_whatever_trace_context_the_caller_sends(AccessPermissions? permissions)
    {
        using var client = permissions is { } granted ? await _factory.CreateClientAsync(granted) : _factory.CreateClient();
        _seen.Activities.Clear();

        using var request = WithACallersTraceContext(HttpMethod.Get, "/v1/network/engine");
        var response = await client.SendAsync(request);

        Assert.Equal(permissions is null ? HttpStatusCode.Unauthorized : HttpStatusCode.OK, response.StatusCode);

        // The request did have an activity, so what follows is said about something.
        var activity = Assert.Single(_seen.Activities);
        Assert.Null(activity.ParentId);
        Assert.Equal(default, activity.ParentSpanId);
        Assert.False(activity.HasRemoteParent);
        Assert.NotEqual(CallersTrace, activity.TraceId.ToHexString());
        Assert.Null(activity.TraceStateString);
        Assert.Empty(activity.Baggage);
    }

    [Fact]
    public async Task The_trace_id_an_answer_names_is_not_the_one_the_caller_sent()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Control);

        using var request = WithACallersTraceContext(HttpMethod.Put, "/v1/network/routing/proxy-groups/Exit/selection");
        request.Content = Json.Body(new { proxy = "nowhere" });
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("traceId", body, StringComparison.Ordinal);
        Assert.DoesNotContain(CallersTrace, body, StringComparison.Ordinal);
        Assert.DoesNotContain(CallersSpan, body, StringComparison.Ordinal);
    }

    /// <summary>Writes down, at the front of the daemon's pipeline, the activity each request runs under.</summary>
    private sealed class RequestActivities : IStartupFilter
    {
        public ConcurrentQueue<Activity> Activities { get; } = [];

        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => application =>
        {
            application.Use(async (context, following) =>
            {
                if (Activity.Current is { } activity)
                {
                    Activities.Enqueue(activity);
                }

                await following(context);
            });
            next(application);
        };
    }
}
