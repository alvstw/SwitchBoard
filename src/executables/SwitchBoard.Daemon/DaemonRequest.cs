using System.Text.Json;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon;

// One authenticated request on either transport. Only the server supplies the audit context.
internal sealed class DaemonRequest(IMessageBus bus, ControlActionContext context, CancellationToken cancellationToken)
{
    internal ControlActionContext Context => context;
    internal AccessPermission Permission => context.Actor.Permission;

    internal ValueTask<Result<string>> Send<T>(IRequest<Result<T>> request) =>
        Send(request, static value => JsonSerializer.Serialize(value, DaemonHttpJsonContext.For<T>()));

    internal async ValueTask<Result<string>> Send<T>(IRequest<Result<T>> request, Func<T, string> project)
    {
        var result = await bus.SendAsync(request, cancellationToken);
        return result.Map(project);
    }

    internal async ValueTask<Result<string>> Send(IRequest<UnitResult> request)
    {
        var result = await bus.SendAsync(request, cancellationToken);
        return result.Map(static () => "{}");
    }

    internal ValueTask<Result<string>> Issue(IssueTokenRequest input) =>
        Send(new IssueAccessTokenCommand(input.Label, input.Permission, input.ExpiresAtUtc, context));

    internal ValueTask<Result<string>> Validate(ValidateConfigRequest input) =>
        Send(new ValidateNetworkConfigCommand(input.CanonicalSnapshotJson, input.NewSecretPayloads, input.SecretChanges));

    internal ApplyNetworkConfigCommand ApplyCommand(ApplyConfigRequest input) =>
        new(input.CanonicalSnapshotJson, input.Summary, context, input.NewSecretPayloads, input.ExpectedActiveRevision,
            input.ClientRequestKey, input.SecretChanges);

    internal BeginApplyNetworkConfigCommand BeginApplyCommand(ApplyConfigRequest input) =>
        new(input.CanonicalSnapshotJson, input.Summary, context, input.NewSecretPayloads, input.ExpectedActiveRevision,
            input.ClientRequestKey, input.SecretChanges);

    internal ValueTask<Result<string>> Apply(ApplyConfigRequest input) => Send(ApplyCommand(input));

    internal RollbackNetworkConfigCommand RollbackCommand(RollbackRequest input) =>
        new(input.TargetRevision, context, input.ExpectedActiveRevision, input.ClientRequestKey);

    internal BeginRollbackNetworkConfigCommand BeginRollbackCommand(RollbackRequest input) =>
        new(input.TargetRevision, context, input.ExpectedActiveRevision, input.ClientRequestKey);

    internal ValueTask<Result<string>> Rollback(RollbackRequest input) => Send(RollbackCommand(input));

    // The export handler already produces a complete redacted JSON document.
    internal ValueTask<Result<string>> Export() => bus.SendAsync(new ExportRedactedConfigQuery(), cancellationToken);

    internal ValueTask<Result<string>> Fetch(FetchRequest input) =>
        Send(new FetchGeodataCommand(input.Kind, input.SourceUri, input.ExpectedSha256Hex, input.PinnedVersion, context));

    internal ValueTask<Result<string>> Import(ImportRequest input) =>
        Send(new ImportGeodataCommand(input.Kind, input.LocalSourcePath, input.ExpectedSha256Hex, context));

    internal ValueTask<Result<string>> Mode(ModeRequest input) => Send(new SetRecoveryModeCommand(input.Mode, context));
}
