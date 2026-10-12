# Messaging (Wolverine)

Read this when you add or change a message, a handler, an event, a middleware, or anything about the bus.

- Every use case is a message with exactly one handler. Programs reach a module only through
  `IMessageBus.RequestAsync`; they never call a handler, a repository, or the engine adapter.
- A request is a record in its owner's `Contracts` project implementing `IQuery<T>` or `ICommand<T>`. Every
  command also implements `IControlCommand` and is audited, whichever module it belongs to; no query is.
- A message that no program sends, because its owner sends it to itself, is a record in `Application` beside
  its handler: `RecordControlAction`, which the audit middleware sends, and `TrimStore` and
  `RefreshAuditIntegrity`, which the store's trimmer sends one after the other. It is not a request, it is
  neither a query nor a command, and it is not audited.
- What is asked every few seconds is answered from what is kept, never by doing the work again: the trail's
  integrity is what the daily upkeep found, kept in memory behind a port in `Internal`, and the query that
  verifies now keeps nothing.
- A handler is a public static class ending in `Handler` with a static `Handle` method, in the context's folder
  of its owner's `Application` project. It answers with `Result<T, Error>` and returns domain events in
  `OutgoingMessages`. A request is handled by the owner whose contracts declare it.
- The bus finds an owner's handlers because `<Owner>Module.ConfigureMessaging` includes that owner's assembly,
  and composition calls it. Policies that belong to one owner are set there, not in composition.
- A control command handler takes the `ControlActionTrace` and ends with `return trace.Complete(result)`. It
  never writes audit entries itself.
- Do not chain handlers to build a workflow. One message, one handler; use events for what follows.
- After changing a handler signature, adding or removing a handler, or changing a middleware or bus policy, run
  `dotnet run --project tools/SwitchBoard.CodeGen` and commit the regenerated files. Never edit generated files.
- Keep `TypeLoadMode.Static` and manual extension discovery. Do not reference `WolverineFx.RuntimeCompilation`.
- A message that carries a secret overrides `ToString` to redact it and is never published to a queue.

## The patterns

One use case from end to end: selecting a member of a proxy group. The code is the repository's own; a test
fails when an example here is no longer in the file it names.

- **A request says what it answers with.** A query only reads; a command asks for a change.

From `src/platform/SwitchBoard.Platform.Contracts/Messaging/IRequest.cs`:

```csharp
public interface IRequest<TResponse>;

/// <summary>A request that only reads. Handling it changes nothing an observer could notice.</summary>
public interface IQuery<TResponse> : IRequest<TResponse>;

/// <summary>A request that asks for a change.</summary>
public interface ICommand<TResponse> : IRequest<TResponse>;
```

- **A message is a record in its owner's `Contracts`.** A command also describes itself for the audit trail,
  and names who asked.

From `src/modules/Network/SwitchBoard.Network.Contracts/Routing/RoutingMessages.cs`:

```csharp
/// <summary>Lists every proxy group in the order the engine's configuration declares them.</summary>
public sealed record ListProxyGroups : IQuery<IReadOnlyList<ProxyGroupDto>>;

/// <summary>
/// Makes a member the selection of a proxy group. Answers with the group as the engine reports it afterwards.
/// </summary>
public sealed record SelectProxy(string GroupName, string ProxyName, ActorDto Actor)
    : ICommand<ProxyGroupDto>, IControlCommand
{
    ControlActionKind IControlCommand.ActionKind => ControlActionKind.SelectProxy;

    string IControlCommand.AuditTarget => GroupName;

    string? IControlCommand.AuditRequestedValue => ProxyName;
}
```

- **A program sends the message and turns the answer into its own kind of reply.** It decides nothing.

From `src/executables/SwitchBoard.Daemon/Endpoints/Network/Routing/SelectProxyEndpoint.cs`:

```csharp
public sealed class SelectProxyEndpoint(IMessageBus bus)
    : Endpoint<SelectProxyRequest, Results<Ok<ProxyGroupDto>, ProblemHttpResult>>
{
    public override void Configure()
    {
        Put("/v1/network/routing/proxy-groups/{groupName}/selection");
        Permissions(PermissionClaims.For(AccessPermissions.Control));
    }

    public override Task<Results<Ok<ProxyGroupDto>, ProblemHttpResult>> ExecuteAsync(SelectProxyRequest req, CancellationToken ct) =>
        bus.RequestAsync(new SelectProxy(req.GroupName, req.Proxy, User.ToActor()), ct).ToHttpResult();
}
```

- **A query's handler** is a static class named for its message, with one static `Handle`. What it needs is
  in its parameters: the bus hands it the ports.

From `src/modules/Network/SwitchBoard.Network.Application/Routing/ListProxyGroupsHandler.cs`:

```csharp
public static class ListProxyGroupsHandler
{
    public static Task<Result<IReadOnlyList<ProxyGroupDto>, Error>> Handle(
        ListProxyGroups query,
        IProxyGroupRepository proxyGroups,
        CancellationToken cancellation) =>
        proxyGroups.GetListAsync(cancellation)
            .Map(IReadOnlyList<ProxyGroupDto> (groups) => [.. groups.Select(group => group.ToDto())]);
}
```

- **A command's handler** also takes the `ControlActionTrace`, tells it what it found, and ends with
  `trace.Complete`. The bus writes the audit entry from that, whatever the outcome. Events go out in
  `OutgoingMessages`, and only for what really happened.

From `src/modules/Network/SwitchBoard.Network.Application/Routing/SelectProxyHandler.cs`:

```csharp
public static async Task<(Result<ProxyGroupDto, Error>, OutgoingMessages)> Handle(
    SelectProxy command,
    ControlActionTrace trace,
    IProxyGroupRepository proxyGroups,
    TimeProvider timeProvider,
    CancellationToken cancellation)
{
    var events = new OutgoingMessages();
// ...
.Tap(found => trace.ObservePreviousValue(found.Group.Selected?.Value))
// ...
events.Add(decided.Change.ToEvent(timeProvider.GetUtcNow()));
// ...
return (trace.Complete(outcome), events);
```

- **An event's handler** is found the same way, by the type of its first parameter. Several handlers may take
  one event; none of them is a step of the use case that raised it.

From `src/modules/Network/SwitchBoard.Network.Application/Observability/NetworkEventLogHandler.cs`:

```csharp
public static void Handle(ProxySelected selected, ILogger logger) => logger.LogInformation(
    "Proxy group {Group} now uses {Current}; it used {Previous}.",
    selected.Group,
    selected.Current,
    selected.Previous ?? "nothing");
```

- **An owner adds its handlers and its policies to the bus in its own module class.** Ports are resolved for
  each message, so the generated code does not depend on which implementation is registered.

From `src/platform/SwitchBoard.Platform.Application/PlatformModule.cs`:

```csharp
public static void ConfigureMessaging(WolverineOptions options)
{
    ArgumentNullException.ThrowIfNull(options);

    options.Discovery.IncludeAssembly(typeof(PlatformModule).Assembly);

    // The module's ports are resolved from the container for each message rather than constructed inline.
    // Their implementations are internal to their assemblies, and this keeps the generated code independent
    // of which implementation a host or a test registers.
    options.CodeGeneration.AlwaysUseServiceLocationFor<IAccessTokenRepository>();
    options.CodeGeneration.AlwaysUseServiceLocationFor<IControlAuditRepository>();
    options.CodeGeneration.AlwaysUseServiceLocationFor<IAuditIntegrityRecord>();
    options.CodeGeneration.AlwaysUseServiceLocationFor<IStoreJournal>();

    // Every control command, whichever module it belongs to, is audited by the bus itself.
    options.Policies.ForMessagesOfType<IControlCommand>().AddMiddleware(typeof(ControlAuditMiddleware));

    // "Last used" updates are written one at a time so they never contend with each other for the database.
    options.LocalQueueFor<AccessTokenUsed>().Sequential();
}
```

- **Composition configures the bus once**, for every program, and names each owner.

From `src/composition/SwitchBoard.Composition/SwitchBoardServiceCollectionExtensions.cs`:

```csharp
private static void ConfigureMessaging(WolverineOptions options)
{
    options.ServiceName = "SwitchBoard";

    // The code generated for every module's handlers lives in this assembly, whichever host is running.
    options.ApplicationAssembly = typeof(SwitchBoardServiceCollectionExtensions).Assembly;

    // SECURITY INVARIANT: the pipeline around each handler is generated ahead of time and compiled into
    // this assembly. Nothing is compiled at runtime, and no compiler ships with the hosts. After changing
    // a handler signature or a policy, regenerate with tools/SwitchBoard.CodeGen.
    options.CodeGeneration.TypeLoadMode = TypeLoadMode.Static;

    // One process, one node: no leader election and no cross-node agents.
    options.Durability.Mode = DurabilityMode.Solo;

    // Each module adds its own handlers and policies. Handlers are found in the assemblies named there
    // and nowhere else.
    PlatformModule.ConfigureMessaging(options);
    NetworkModule.ConfigureMessaging(options);
    MachineModule.ConfigureMessaging(options);
}
```

- Then regenerate, and commit what was generated with the change: `dotnet run --project tools/SwitchBoard.CodeGen`.
