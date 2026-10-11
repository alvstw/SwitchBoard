# Results (CSharpFunctionalExtensions)

Read this when you return, read, or define a failure, or when the results analyzer reports something.

- An expected failure is a `Result<T, Error>` or `UnitResult<Error>`; something that may be absent is a
  `Maybe<T>`. Do not throw for either, and do not return null for the second.
- Each kind of failure is its own `Error` subtype in `SwitchBoard.Kernel` or the context's folder of its owner's
  model. Never branch on message text.
- Exceptions are for defects: a null argument, an impossible state, corrupt stored data.
- Use `Bind`, `Map`, `Tap`, and `Check` where the steps are linear; write plain statements where they are not.
- `CSharpFunctionalExtensions.Analyzers` checks every project that references the kernel, and no test project.
  A project that uses a result references the kernel itself, not through another project's reference.
  A result's `Value` is read only after a check of `IsSuccess` or `IsFailure` that the analyzer can see: an
  `if`, a ternary, or a property pattern. Where a failure at that point would be a defect, say so in code:
  check, and throw with what was refused. If the analyzer itself fails, with AD0001, rewrite the method it
  failed on. It is never switched off, and its rule is never turned down.

## The patterns

The code is the repository's own; a test fails when an example here is no longer in the file it names.

- **Every failure is an `Error`**, and each kind is a type. The kernel has five: `InvalidValueError`,
  `NotFoundError`, `BusinessRuleError`, `UnavailableError`, `UnauthenticatedError`. A context's own rules derive
  from them.

From `src/platform/SwitchBoard.Kernel/Results/Error.cs`:

```csharp
/// <summary>
/// A failure the model defines, carried as the error side of a result instead of being thrown. Each kind of
/// failure is its own type, so callers branch on types and never on message text. Messages are authored by
/// SwitchBoard and are safe to show to an authenticated caller and to store in the audit trail.
/// </summary>
public abstract record Error(string Message);
```

- **Return the failure; do not throw it.** An error converts to a failed result by itself, and a value to a
  successful one, so a method that decides simply returns one or the other.

From `src/modules/Network/SwitchBoard.Network.Domain/Routing/ProxyName.cs`:

```csharp
public static Result<ProxyName, Error> Create(string? value)
{
    if (string.IsNullOrWhiteSpace(value) || value.Length > ProxyNameConsts.MaxLength)
    {
        return new InvalidValueError(
            $"A proxy name must be between 1 and {ProxyNameConsts.MaxLength} characters and not blank.");
    }

    if (value.Any(char.IsControl))
    {
        return new InvalidValueError("A proxy name must not contain control characters.");
    }

    return new ProxyName(value);
}
```

- **Chain the steps while they are linear.** `Bind` for a step that can fail, `Map` for one that cannot, `Tap`
  for a side effect on success, `Check` for a step whose own value is not needed. The first failure ends the
  chain and is what comes out.

From `src/modules/Network/SwitchBoard.Network.Application/Routing/SelectProxyHandler.cs`:

```csharp
var decision = await ProxyName.Create(command.GroupName)
    .Bind(groupName => ProxyName.Create(command.ProxyName).Map(proxyName => (GroupName: groupName, ProxyName: proxyName)))

    // SECURITY INVARIANT: a selection reaches the engine only after the engine itself listed both the
    // group and the member. Caller-supplied names are never forwarded on trust.
    .Bind(names => proxyGroups.GetAsync(names.GroupName, cancellation).Map(group => (Group: group, names.ProxyName)))
    .Tap(found => trace.ObservePreviousValue(found.Group.Selected?.Value))
    .Bind(found => found.Group.Select(found.ProxyName).Map(change => (found.Group, Change: change)));
```

- **Read a result where the analyzer can see the check.** `TryGetValue` gives the value and the error in one
  step.

From `src/executables/SwitchBoard.Daemon/Http/ResultExtensions.cs`:

```csharp
public static Results<Ok<TResponse>, ProblemHttpResult> ToHttpResult<TResponse>(this Result<TResponse, Error> result) =>
    result.TryGetValue(out var value, out var error) ? TypedResults.Ok(value) : error.ToProblem();
```

- **Where a failure would be a defect, say so in code**: check, and throw with what was refused.

From `src/platform/SwitchBoard.Platform.Application/Audit/AuditMappings.cs`:

```csharp
// The name was cleaned and bounded above, so the model accepts it. Anything else is a defect.
return created.IsSuccess
    ? created.Value
    : throw new InvalidOperationException($"An actor's name was refused after it had been cleaned: {created.Error.Message}");
```

- **The kind of error decides what a caller is told**, in one place for each program. Nothing branches on a
  message's text.

From `src/executables/SwitchBoard.Daemon/Http/ResultExtensions.cs`:

```csharp
var (status, title) = error switch
{
    InvalidValueError => (StatusCodes.Status400BadRequest, "The request contains an invalid value."),
    UnauthenticatedError => (StatusCodes.Status401Unauthorized, "The request is not authenticated."),
    NotFoundError => (StatusCodes.Status404NotFound, "The resource was not found."),
    BusinessRuleError => (StatusCodes.Status409Conflict, "The request is not allowed in the current state."),
    UnavailableError => (StatusCodes.Status503ServiceUnavailable, "The engine is unavailable."),
    _ => (StatusCodes.Status500InternalServerError, "The request could not be completed."),
};
```

- A step with nothing to answer returns `UnitResult<Error>`. Something that may be absent is a `Maybe<T>`.
