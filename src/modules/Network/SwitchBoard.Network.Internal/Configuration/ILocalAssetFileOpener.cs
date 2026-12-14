using SwitchBoard.Kernel;

namespace SwitchBoard.Network.Internal.Configuration;

/// <summary>
/// Opens an operator-supplied local asset file once without following symlinks in any path component,
/// verifies via fstat on the open descriptor that it is a non-empty regular file within the byte cap,
/// and returns a stream backed by that verified descriptor.
/// </summary>
public interface ILocalAssetFileOpener
{
    Result<Stream> OpenRegularNoFollow(string canonicalAbsolutePath, long maxBytes, string? forbiddenRootDirectory = null);
}
