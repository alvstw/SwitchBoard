using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.Application.Posture;

public static class GetPostureHandler
{
    public static async Task<Result<PostureDto, Error>> Handle(GetPosture query, IPostureRecord record, CancellationToken cancellation)
    {
        var posture = await record.LatestAsync(cancellation);
        return posture.ToDto(query.WithMemberNames);
    }
}
