using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Application.Storage;

internal static class RetentionMappings
{
    /// <summary>The audit trail's retention as the settings give it.</summary>
    public static AuditRetention ToAuditRetention(this RetentionOptions options)
    {
        var created = AuditRetention.Create(options.AuditDays, options.AuditEntries);

        // The settings were held to the model's ranges when they were read, so the model accepts them.
        // Anything else is a defect.
        return created.IsSuccess
            ? created.Value
            : throw new InvalidOperationException($"The audit trail's retention was refused after its settings had been validated: {created.Error.Message}");
    }

    /// <summary>How long a dead access token is kept, as the settings give it.</summary>
    public static DeadTokenRetention ToDeadTokenRetention(this RetentionOptions options)
    {
        var created = DeadTokenRetention.Create(options.DeadTokenDays);

        return created.IsSuccess
            ? created.Value
            : throw new InvalidOperationException($"The retention of dead access tokens was refused after its settings had been validated: {created.Error.Message}");
    }
}
