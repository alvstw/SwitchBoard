using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Access;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Application.Preferences;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Preferences;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Preferences;

namespace SwitchBoard.Platform.Application;

public static class PlatformApplicationRegistration
{
    public static StaticMessageBus.Builder RegisterPlatformHandlers(
        this StaticMessageBus.Builder builder,
        IAccessTokenRepository tokens,
        BrowserSessionService sessions,
        IFsmTransitionStore transitions,
        IUserPreferencesRepository preferences,
        IUpdateFeedPort? updates = null)
    {
        var recorder = builder.Recorder;
        var access = new AccessHandlers(tokens, sessions, builder.Bus, recorder.Clock);
        var audit = new AuditHandlers(recorder.Repository, recorder.Anchor, transitions);
        var prefs = new PreferencesHandlers(preferences, builder.Bus, builder.Stream, recorder.Clock);
        var update = new UpdateHandlers(updates);
        return builder
            .RegisterHandler<ListAccessTokensQuery, IReadOnlyList<AccessTokenDto>>(access.ListAsync)
            .RegisterHandler<AuthenticateBearerTokenQuery, ActorDto>(access.AuthenticateBearerAsync)
            .RegisterHandler<IssueAccessTokenCommand, IssuedAccessTokenDto>(access.IssueAsync)
            .RegisterHandler<RevokeAccessTokenCommand, UnitResult>(access.RevokeAsync)
            .RegisterHandler<IssueLoginNonceCommand, IssuedLoginNonceDto>(access.IssueNonceAsync)
            .RegisterHandler<ExchangeLoginNonceCommand, BrowserSessionDto>(access.ExchangeNonceAsync)
            .RegisterHandler<GetBrowserSessionQuery, BrowserSessionDto>(access.GetSessionAsync)
            .RegisterHandler<LogoutBrowserSessionCommand, UnitResult>(access.LogoutSessionAsync)
            .RegisterHandler<QueryAuditLogQuery, AuditQueryResultDto>(audit.QueryAsync)
            .RegisterHandler<VerifyAuditChainCommand, AuditVerificationResultDto>(audit.VerifyAsync)
            .RegisterHandler<QueryFsmTransitionsQuery, IReadOnlyList<FsmTransitionRecord>>(audit.QueryFsmTransitionsAsync)
            .RegisterHandler<GetUserPreferencesQuery, UserPreferencesDto>(prefs.GetAsync)
            .RegisterHandler<UpdateUserPreferencesCommand, UserPreferencesDto>(prefs.UpdateAsync)
            .RegisterHandler<GetUpdateStatusQuery, UpdateStatusDto>(update.GetStatusAsync)
            .RegisterHandler<CheckForUpdateCommand, UpdateStatusDto>(update.CheckAsync);
    }
}
