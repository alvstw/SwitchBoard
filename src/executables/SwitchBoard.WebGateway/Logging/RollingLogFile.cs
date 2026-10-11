using System.Globalization;

namespace SwitchBoard.WebGateway.Logging;

/// <summary>
/// The files of the gateway's log, in a directory that is the gateway's own: <c>name.log</c> is the one being
/// written, <c>name.1.log</c> the one before it, and so on. It is used by one writer at a time.
/// </summary>
internal sealed class RollingLogFile : IDisposable
{
    /// <summary>How often rolled files are looked over for their age while the log is being written.</summary>
    public static readonly TimeSpan LookedOverEvery = TimeSpan.FromDays(1);

    private const string Extension = ".log";

    // The gateway's account writes it and its group may read it. Nobody else has any business with it.
    private const UnixFileMode Mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;

    private readonly string directory;
    private readonly string name;
    private readonly LogLimits limits;
    private readonly TimeProvider time;
    private FileStream? _stream;
    private long _size;
    private DateTimeOffset _lookedOverAt;

    public RollingLogFile(string directory, string name, LogLimits limits, TimeProvider time)
    {
        // The name becomes part of every path this class writes, moves, and deletes.
        if (string.IsNullOrEmpty(name) || name != Path.GetFileName(name) || name.StartsWith('.') || name.Contains('*', StringComparison.Ordinal) || name.Contains('?', StringComparison.Ordinal))
        {
            throw new ArgumentException($"'{name}' is not a plain name for a log.", nameof(name));
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(limits.FileBytes, 2, nameof(limits));
        ArgumentOutOfRangeException.ThrowIfLessThan(limits.Files, 2, nameof(limits));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(limits.Age, TimeSpan.Zero, nameof(limits));

        this.directory = Path.GetFullPath(directory);
        this.name = name;
        this.limits = limits;
        this.time = time;
    }

    public string Current => Path.Combine(directory, name + Extension);

    public string Rolled(int number) => Path.Combine(directory, string.Create(CultureInfo.InvariantCulture, $"{name}.{number}{Extension}"));

    // SECURITY INVARIANT: no file of the log is ever larger than its limit, whatever is handed over at once:
    // the log's files and its limit are its cap, and a cap that a burst can pass is none.
    /// <summary>
    /// Appends whole lines, with one write where they fit. Where they do not, the lines that fit are written,
    /// the file is rolled, and the rest goes on in the next. A line longer than a whole file is cut to one.
    /// </summary>
    public void Append(ReadOnlySpan<byte> lines)
    {
        while (!lines.IsEmpty)
        {
            _stream ??= Open();
            if (time.GetUtcNow() - _lookedOverAt >= LookedOverEvery)
            {
                RemoveWhatIsNotKept();
            }

            var room = limits.FileBytes - _size;
            if (lines.Length <= room)
            {
                Write(lines);
                return;
            }

            var fitting = room > 0 ? lines[..(int)room].LastIndexOf((byte)'\n') + 1 : 0;
            if (fitting > 0)
            {
                Write(lines[..fitting]);
                lines = lines[fitting..];
            }
            else if (_size > 0)
            {
                Roll();
            }
            else
            {
                // The file is empty and the first line is longer than a file may be. It is cut where a
                // character ends, and still ends its line.
                var ends = lines.IndexOf((byte)'\n');
                var line = ends < 0 ? lines : lines[..(ends + 1)];
                var kept = (int)limits.FileBytes - 1;
                while (kept > 0 && (line[kept] & 0xC0) == 0x80)
                {
                    kept--;
                }

                Write(line[..kept]);
                Write("\n"u8);
                lines = lines[line.Length..];
            }
        }
    }

    private void Write(ReadOnlySpan<byte> bytes)
    {
        _stream!.Write(bytes);
        _size += bytes.Length;
    }

    /// <summary>Lets go of the file. The next line opens it again: it is what follows a write that failed.</summary>
    public void Close()
    {
        _stream?.Dispose();
        _stream = null;
    }

    public void Dispose() => Close();

    private void Roll()
    {
        Close();
        File.Delete(Rolled(limits.Files - 1));
        for (var number = limits.Files - 2; number >= 1; number--)
        {
            if (File.Exists(Rolled(number)))
            {
                File.Move(Rolled(number), Rolled(number + 1), overwrite: true);
            }
        }

        File.Move(Current, Rolled(1), overwrite: true);
        _stream = Open();
    }

    private FileStream Open()
    {
        Directory.CreateDirectory(directory);
        if (new FileInfo(Current).LinkTarget is not null)
        {
            throw new IOException($"'{Current}' is a link. The log is not written through one.");
        }

        var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.Read, BufferSize = 0 };
        options.UnixCreateMode = Mode;

        var stream = new FileStream(Current, options);
        _size = stream.Length;
        RemoveWhatIsNotKept();
        return stream;
    }

    /// <summary>Deletes rolled files past their age, and any numbered beyond what is kept.</summary>
    private void RemoveWhatIsNotKept()
    {
        _lookedOverAt = time.GetUtcNow();
        var oldest = _lookedOverAt - limits.Age;
        foreach (var file in new DirectoryInfo(directory).EnumerateFiles(name + ".*" + Extension))
        {
            var number = file.Name.AsSpan(name.Length + 1, file.Name.Length - name.Length - 1 - Extension.Length);
            if (file.LinkTarget is null
                && int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                && (parsed >= limits.Files || file.LastWriteTimeUtc < oldest))
            {
                file.Delete();
            }
        }
    }
}
