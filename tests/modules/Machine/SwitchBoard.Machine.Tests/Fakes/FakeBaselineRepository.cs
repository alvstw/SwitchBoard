using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.Tests.Fakes;

/// <summary>
/// The baseline kept as rows, as the store keeps them, and read back through the model the way the store's
/// repository reads them: what a test puts in a row is taken as input.
/// </summary>
internal sealed class FakeBaselineRepository : IBaselineRepository
{
    private readonly Lock _gate = new();

    public List<StoredSet> Sets { get; } = [];

    public List<StoredMember> Members { get; } = [];

    /// <summary>How many sets were written.</summary>
    public int Writes { get; private set; }

    /// <summary>What an approval waits for before its step begins, as one waits for the store's write lock.</summary>
    public Func<Task>? BeforeTheStep { get; set; }

    public Task<Result<MachineBaseline, Error>> GetAsync(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            return Task.FromResult(Result.Success<MachineBaseline, Error>(MachineBaseline.Stored([.. Sets], [.. Members])));
        }
    }

    public async Task<Result<TResult, Error>> ApproveAsync<TResult>(
        Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
        CancellationToken cancellationToken)
    {
        if (BeforeTheStep is { } waits)
        {
            await waits();
        }

        lock (_gate)
        {
            var decided = approve(MachineBaseline.Stored([.. Sets], [.. Members]));
            if (decided.TryGetValue(out var done))
            {
                foreach (var set in done.Approval.Approved)
                {
                    var before = Sets.Where(row => row.Set == (int)set.Set).Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
                    Sets.RemoveAll(row => row.Set == (int)set.Set);
                    Members.RemoveAll(row => row.SetId is { } id && before.Contains(id));
                    Sets.Add(new StoredSet(set.Id.ToString(), (int)set.Set, set.At, set.By.Value, set.On.HasValue, set.On.TryGetValue(out var on) ? on.ToString() : null));
                    Members.AddRange(set.Members.Select(member =>
                        new StoredMember(member.Id.ToString(), set.Id.ToString(), member.Member.Identity.Value, member.Member.Fingerprint.Value)));
                    Writes++;
                }
            }

            return decided.Map(outcome => outcome.Result);
        }
    }
}
