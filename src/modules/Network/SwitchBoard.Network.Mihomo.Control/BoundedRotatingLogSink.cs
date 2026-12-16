using System.Text;

namespace SwitchBoard.Network.Mihomo.Control;

public sealed class BoundedRotatingLogSink
{
    private const int MaxBytes = 10 * 1024 * 1024;
    private const int MaxFiles = 5;
    private readonly Lock _gate = new();
    private readonly string _path;
    private readonly TimeProvider _timeProvider;

    public BoundedRotatingLogSink(string logPath, TimeProvider? timeProvider = null)
    {
        _path = EngineFiles.RequirePath(logPath);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Output can contain arbitrary credentials, including across read boundaries. Only write authored
    // classifications. Even unrecognized secrets and error messages never reach disk.
    public void Write(ReadOnlySpan<byte> output, bool standardError)
    {
        var sensitive = output.IndexOf("password"u8) >= 0 || output.IndexOf("token"u8) >= 0 || output.IndexOf("secret"u8) >= 0
            || output.IndexOf("Authorization"u8) >= 0 || output.IndexOf("private-key"u8) >= 0
            || output.IndexOf("pre-shared-key"u8) >= 0 || output.IndexOf("preSharedKey"u8) >= 0
            || output.IndexOf("uuid"u8) >= 0;
        var source = standardError ? "stderr" : "stdout";
        var category = sensitive ? "credentials redacted" : "output withheld";
        var line = Encoding.UTF8.GetBytes($"{_timeProvider.GetUtcNow():O} {source} [{category}]\n");

        lock (_gate)
        {
            var directory = Path.GetDirectoryName(_path)!;
            EngineFiles.CheckParents(directory);
            Directory.CreateDirectory(directory, EngineFiles.PrivateDirectory);
            EngineFiles.CheckParents(_path);
            var file = new FileInfo(_path);
            if (file.LinkTarget is not null)
            {
                throw new IOException("Invalid engine log path.");
            }

            if (file.Exists)
            {
                using var existing = EngineFiles.OpenRegular(_path, MaxBytes, privateFile: true, allowEmpty: true);
                if (existing.Length + line.Length > MaxBytes)
                {
                    Rotate();
                }
            }

            using var stream = new FileStream(_path, new FileStreamOptions
            {
                Mode = FileMode.Append,
                Access = FileAccess.Write,
                Share = FileShare.Read,
                UnixCreateMode = EngineFiles.PrivateFile,
            });
            stream.Write(line);
        }
    }

    private void Rotate()
    {
        File.Delete($"{_path}.{MaxFiles - 1}");
        for (var index = MaxFiles - 2; index >= 0; index--)
        {
            var source = index == 0 ? _path : $"{_path}.{index}";
            if (File.Exists(source))
            {
                File.Move(source, $"{_path}.{index + 1}");
            }
        }
    }
}
