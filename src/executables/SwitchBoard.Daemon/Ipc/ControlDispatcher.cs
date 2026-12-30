using System.Text.Json;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;

namespace SwitchBoard.Daemon.Ipc;

internal sealed class ControlDispatcher(IMessageBus bus, TimeProvider clock)
{
    internal async Task<IpcResponseFrame> DispatchAsync(IpcRequestFrame frame, uint peerUid, CancellationToken ct)
    {
        var actor = new ActorDto(ActorKind.LocalOperator, $"uid:{peerUid}", AccessPermission.Administer);
        var context = new ControlActionContext(actor, frame.RequestId, clock.GetUtcNow());
        var request = new DaemonRequest(bus, context, ct);
        var payload = frame.PayloadJson ?? "{}";
        T Read<T>() where T : class =>
            JsonSerializer.Deserialize(payload, DaemonHttpJsonContext.For<T>()) ?? throw new JsonException();

        try
        {
            var result = await ExecuteAsync();
            return result.IsSuccess
                ? new(IpcSocketPolicy.ProtocolVersion, frame.RequestId, true, result.Value)
                : Failure(frame.RequestId, result.Error.Code,
                    result.Error.Code is ErrorCode.Internal or ErrorCode.EngineError ? "Request failed." : result.Error.Message);
        }
        catch (JsonException)
        {
            return Failure(frame.RequestId, ErrorCode.ProtocolViolation, "Invalid command payload.");
        }

        async ValueTask<Result<string>> ExecuteAsync()
        {
            switch (frame.Command)
            {
                case ConfigValidate: return await request.Validate(Read<ValidateConfigRequest>());
                case ConfigApply: return await request.Apply(Read<ApplyConfigRequest>());
                case ConfigListRevisions: return await request.Send(Read<ListConfigRevisionsQuery>());
                case ConfigRollback: return await request.Rollback(Read<RollbackRequest>());
                case GeodataFetch: return await request.Fetch(Read<FetchRequest>());
                case GeodataImport: return await request.Import(Read<ImportRequest>());
                case RoutingSelectProxy:
                    var select = Read<ControlSelectRequest>();
                    return await request.Send(new SelectProxyCommand(select.GroupName, select.ProxyName, context));
                case RoutingSelectGlobal:
                    return await request.Send(new SelectGlobalTargetCommand(Read<SelectGlobalTargetRequest>().Target, context));
                case RecoverySetMode: return await request.Mode(Read<ModeRequest>());
                // SECURITY INVARIANT: INV-ROOT-ANCHORS
                // Prepare a fresh digest only. Pinning it requires a separate operator request directly to Root.
                case MachineTamperingApprove:
                    return await request.Send(new PrepareMachineTamperingApprovalCommand(Read<ApprovalRequest>().SeenDigest, context));
                case AccessTokenIssue: return await request.Issue(Read<IssueTokenRequest>());
                case AccessTokenRevoke: return await request.Send(new RevokeAccessTokenCommand(Read<RevokeTokenRequest>().TokenId, context));
                case AuditQuery: return await request.Send(Read<QueryAuditLogQuery>());
                case ConfigImport:
                    return await request.Send(new ImportNetworkConfigCommand(Read<ImportConfigRequest>().RawEngineConfigPayload));
                case ConfigImportApply:
                    var input = Read<ImportAndApplyConfigRequest>();
                    return await request.Send(new ImportAndApplyNetworkConfigCommand(input.RawEngineConfigPayload,
                        input.Summary, context, input.ExpectedActiveRevision, input.ClientRequestKey));
                case ProviderSync:
                    var sync = Read<SyncRequest>();
                    return await request.Send(new SyncProviderCommand(sync.Kind, sync.ProviderName, sync.SourceUri,
                        sync.ExpectedSha256Hex, context));
                case PlatformPreferencesUpdate:
                    return await request.Send(new UpdateUserPreferencesCommand(Read<UpdatePreferencesRequest>().TimeZone, context));
            }

            _ = Read<EmptyRequest>();
            return frame.Command switch
            {
                HealthGet => (await bus.SendAsync(new GetNetworkStatusQuery(), ct)).Map(static _ =>
                    JsonSerializer.Serialize(new HealthResponse("ok"), DaemonHttpJsonContext.Default.HealthResponse)),
                EngineGetStatus => await request.Send(new GetNetworkStatusQuery()),
                EngineStart => await request.Send(new StartEngineCommand(context)),
                EngineStop => await request.Send(new StopEngineCommand(context)),
                EngineReload => await request.Send(new ReloadEngineCommand(context)),
                EngineRestart => await request.Send(new RestartEngineCommand(context)),
                ConfigGet => await request.Send(new GetNetworkConfigQuery(actor.Permission)),
                ConfigExport => await request.Export(),
                GeodataGetStatus => await request.Send(new GetGeodataStatusQuery()),
                ProviderGetStatus => await request.Send(new GetProvidersStatusQuery()),
                RoutingListGroups => await request.Send(new ListProxyGroupsQuery()),
                RoutingGetGlobal => await request.Send(new GetGlobalRoutingQuery()),
                RecoveryGetStatus => await request.Send(new GetRecoveryStatusQuery()),
                RecoveryResetCircuit => await request.Send(new ResetRecoveryCircuitCommand(context)),
                GuardGetStatus => await request.Send(new GetGuardStatusQuery()),
                GuardUnseal => await request.Send(new UnsealGuardCommand(context)),
                RoutesGet => await request.Send(new GetRoutesQuery(actor.Permission)),
                LeakAuditRun => await request.Send(new RunLeakAuditCommand(actor.Permission)),
                MachinePostureGet => await request.Send(new GetMachinePostureQuery(actor.Permission)),
                MachinePostureScan => await request.Send(new ScanMachinePostureCommand(actor.Permission)),
                MachineTamperingGet => await request.Send(new GetMachineTamperingQuery()),
                MachineTamperingScan => await request.Send(new ScanMachineTamperingCommand()),
                AccessTokenList => await request.Send(new ListAccessTokensQuery()),
                AuditVerify => await request.Send(new VerifyAuditChainCommand()),
                UiIssueLoginNonce => await request.Send(new IssueLoginNonceCommand(actor)),
                UpdateGetStatus => await request.Send(new GetUpdateStatusQuery()),
                UpdateCheck => await request.Send(new CheckForUpdateCommand()),
                PlatformPreferencesGet => await request.Send(new GetUserPreferencesQuery()),
                _ => new ForbiddenError("Command not permitted."),
            };
        }
    }

    internal static IpcResponseFrame Failure(string id, ErrorCode code, string message) =>
        new(IpcSocketPolicy.ProtocolVersion, id, false, Error: new IpcErrorDto(code, message));
}
