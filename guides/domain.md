# The Model

Read this when you add or change something in a `Domain` project: an aggregate, a value object, an identifier, an event, an error, or a port the model needs.

The patterns below are taken from one use case, selecting a member of a proxy group, in the Routing context.
The code is the repository's own; a test fails when an example here is no longer in the file it names.

- **A value object** wraps a name, an identifier, or constrained text. Its constructor is private, and `Create`
  returns a result. Validation is there and nowhere else, so a value that exists is valid.

From `src/modules/Network/SwitchBoard.Network.Domain/Routing/ProxyName.cs`:

```csharp
public sealed record ProxyName : IComparable<ProxyName>
{
    private ProxyName(string value) => Value = value;

    public string Value { get; }

    // Ordinal, like every other comparison of engine names: no culture may decide that two names are the same.
    public int CompareTo(ProxyName? other) => string.CompareOrdinal(Value, other?.Value);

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

    public override string ToString() => Value;
}
```

- **An aggregate changes only through its own methods**, and a method answers with what happened: a result
  that carries the change, or the rule that forbids it. It publishes nothing and calls nothing; the handler
  does that with what it was given back. Aggregates refer to each other by identity.

From `src/modules/Network/SwitchBoard.Network.Domain/Routing/ProxyGroup.cs`:

```csharp
/// <summary>Decides whether an operator may select a member, and if so what changes.</summary>
public Result<SelectionChange, Error> Select(ProxyName proxy)
{
    ArgumentNullException.ThrowIfNull(proxy);

    if (!AcceptsManualSelection)
    {
        return new ProxyGroupNotSelectableError(Name, Kind);
    }

    if (!Members.Contains(proxy))
    {
        return new ProxyNotInGroupError(Name, proxy);
    }

    var change = new SelectionChange(Name, Selected, proxy);
    Selected = proxy;
    return change;
```

- **A business rule that refuses is an error type of its own**, in the context's folder, derived from one of
  the kernel's kinds. Its message is written here, and is safe to show a caller and to store.

From `src/modules/Network/SwitchBoard.Network.Domain/Routing/RoutingErrors.cs`:

```csharp
/// <summary>The group chooses its member itself and does not take an operator's selection.</summary>
public sealed record ProxyGroupNotSelectableError(ProxyName Group, ProxyGroupKind Kind)
    : BusinessRuleError($"Proxy group '{Group}' is a {Kind} group and does not take a manual selection.");

/// <summary>Only a member of a group can be selected in it.</summary>
public sealed record ProxyNotInGroupError(ProxyName Group, ProxyName Proxy)
    : BusinessRuleError($"'{Proxy}' is not a member of proxy group '{Group}'.");
```

- **A domain event is a fact in the past tense**: a sealed record of plain values, so that it can cross a
  queue or be stored without translation.

From `src/modules/Network/SwitchBoard.Network.Domain/Routing/RoutingEvents.cs`:

```csharp
/// <summary>A proxy group now sends its traffic through a different member.</summary>
public sealed record ProxySelected(string Group, string? Previous, string Current, DateTimeOffset OccurredAt);
```

- **A port is an interface in `Internal`**, in the model's words, answering with results. The model holds no
  port; a handler is handed it. An adapter implements it, and is the only place that knows the technology.

From `src/modules/Network/SwitchBoard.Network.Internal/Routing/IProxyGroupRepository.cs`:

```csharp
public interface IProxyGroupRepository
{
    /// <summary>Returns every group in the order the engine's configuration declares them.</summary>
    Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken);

    /// <summary>Returns one group, or a <see cref="NotFoundError"/> when the engine does not list it.</summary>
    Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken);

    /// <summary>Makes the engine adopt a selection produced by <see cref="ProxyGroup.Select"/>.</summary>
    Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken);
}
```

- Time comes from `TimeProvider`, handed to the handler. The model reads no clock.
- An identifier is a `readonly record struct`. A new one is a UUIDv7 made from that time.
- What the model cannot represent of what the engine reports is left out, never fatal: an enum has an
  `Unknown` member for it.
- `guides/results.md` has how a failure is returned and read; `guides/messaging.md` has the handler.
