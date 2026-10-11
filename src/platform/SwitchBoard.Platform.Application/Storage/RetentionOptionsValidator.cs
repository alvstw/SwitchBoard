using Microsoft.Extensions.Options;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Application.Storage;

/// <summary>
/// Holds the settings to the ranges the model gives them. The ranges are the model's, and so are the words of
/// a refusal; this names the settings they are about.
/// </summary>
internal sealed class RetentionOptionsValidator : IValidateOptions<RetentionOptions>
{
    public ValidateOptionsResult Validate(string? name, RetentionOptions options)
    {
        var failures = new List<string>(2);

        if (AuditRetention.Create(options.AuditDays, options.AuditEntries).TryGetError(out var audit))
        {
            failures.Add($"{RetentionOptions.SectionName}:{nameof(RetentionOptions.AuditDays)}, {RetentionOptions.SectionName}:{nameof(RetentionOptions.AuditEntries)}: {audit.Message}");
        }

        if (DeadTokenRetention.Create(options.DeadTokenDays).TryGetError(out var deadTokens))
        {
            failures.Add($"{RetentionOptions.SectionName}:{nameof(RetentionOptions.DeadTokenDays)}: {deadTokens.Message}");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
