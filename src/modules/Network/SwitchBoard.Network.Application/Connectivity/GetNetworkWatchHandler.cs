using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

public static class GetNetworkWatchHandler
{
    public static Result<NetworkWatchDto, Error> Handle(GetNetworkWatch query, INetworkWatchRecord record) => record.Read().ToDto();
}
