using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Network.Tests.Fakes;

/// <summary>Stands in for the engine: it holds groups and adopts applied selections, as mihomo would.</summary>
internal sealed class FakeProxyGroupRepository : IProxyGroupRepository
{
    public static readonly EngineUnavailableError Unreachable = new("The engine's controller could not be reached.");

    private readonly List<(string Name, ProxyGroupKind Kind, string[] Members)> _definitions = [];
    private readonly Dictionary<string, string?> _selected = [];

    public List<SelectionChange> Applied { get; } = [];

    /// <summary>The token each apply was called with, to prove an apply cannot be cancelled by a caller.</summary>
    public List<CancellationToken> ApplyTokens { get; } = [];

    /// <summary>When set, reading groups fails with this error.</summary>
    public Error? ReadFailure { get; set; }

    /// <summary>When set, applying a selection fails with this error.</summary>
    public Error? ApplyFailure { get; set; }

    /// <summary>When set, the engine becomes unreadable as soon as it has adopted a selection.</summary>
    public bool FailReadsAfterApply { get; set; }

    public FakeProxyGroupRepository With(string name, ProxyGroupKind kind, string? selected, params string[] members)
    {
        _definitions.Add((name, kind, members));
        _selected[name] = selected;
        return this;
    }

    public Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken) =>
        Task.FromResult(ReadFailure is { } failure
            ? Result.Failure<IReadOnlyList<ProxyGroup>, Error>(failure)
            : Result.Success<IReadOnlyList<ProxyGroup>, Error>([.. _definitions.Select(Build)]));

    public async Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken) =>
        (await GetListAsync(cancellationToken)).Bind(groups => Maybe
            .From(groups.FirstOrDefault(group => group.Name == name))
            .ToResult<ProxyGroup, Error>(new NotFoundError("Proxy group", name.Value)));

    public Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken)
    {
        ApplyTokens.Add(cancellationToken);
        if (ApplyFailure is { } failure)
        {
            return Task.FromResult(UnitResult.Failure(failure));
        }

        Applied.Add(change);
        _selected[change.Group.Value] = change.Current.Value;
        if (FailReadsAfterApply)
        {
            ReadFailure = Unreachable;
        }

        return Task.FromResult(UnitResult.Success<Error>());
    }

    private ProxyGroup Build((string Name, ProxyGroupKind Kind, string[] Members) definition) => new(
        ProxyName.Create(definition.Name).Value,
        definition.Kind,
        definition.Members.Select(member => ProxyName.Create(member).Value),
        _selected[definition.Name] is { } selected ? ProxyName.Create(selected).Value : null);
}
