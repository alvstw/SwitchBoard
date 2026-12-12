using System.Runtime.InteropServices;
using SwitchBoard.Root.MacOS.Native;

namespace SwitchBoard.Root.MacOS.Routing;

public interface IPacketDrainSource
{
    /// <summary>Wait at most timeoutMilliseconds. Return zero on timeout and a positive length for one packet.</summary>
    int ReadPacket(Span<byte> buffer, int timeoutMilliseconds);
}

internal sealed class UtunPacketSource : IPacketDrainSource, IDisposable
{
    private readonly int _fd;
    private int _wakeRead;
    private int _wakeWrite;

    internal UtunPacketSource(int fd)
    {
        _fd = fd;
        Span<int> pipe = stackalloc int[2];
        if (DarwinNative.Pipe(pipe) != 0)
        {
            throw new IOException("Could not create guard wakeup pipe.");
        }

        _wakeRead = pipe[0];
        _wakeWrite = pipe[1];
        if (!ConfigurePipeEnd(_wakeRead) || !ConfigurePipeEnd(_wakeWrite))
        {
            Dispose();
            throw new IOException("Could not configure guard wakeup pipe.");
        }
    }

    private static bool ConfigurePipeEnd(int fd)
    {
        if (DarwinNative.Fcntl(fd, 2, 1) < 0) // F_SETFD, FD_CLOEXEC
        {
            return false;
        }

        var flags = DarwinNative.Fcntl(fd, 3); // F_GETFL
        return flags >= 0 && DarwinNative.Fcntl(fd, 4, flags | DarwinNative.NonBlocking) == 0;
    }

    internal void SignalStop()
    {
        var writeFd = Volatile.Read(ref _wakeWrite);
        if (writeFd >= 0)
        {
            ReadOnlySpan<byte> signal = [1];
            _ = DarwinNative.Write(writeFd, signal, 1);
        }
    }

    public int ReadPacket(Span<byte> buffer, int timeoutMilliseconds)
    {
        // Block indefinitely on utun + self-pipe so idle cost is zero polling syscalls and Dispose wakes in < 1 ms.
        Span<PollDescriptor> polls =
        [
            new PollDescriptor { Descriptor = _fd, Events = 1 },
            new PollDescriptor { Descriptor = _wakeRead, Events = 1 },
        ];
        var ready = DarwinNative.Poll(polls, 2, -1);
        if (ready == 0 || (ready < 0 && Marshal.GetLastPInvokeError() == 4))
        {
            return 0;
        }

        if (ready < 0)
        {
            throw new IOException("Guard tunnel poll failed.");
        }

        if (polls[1].Returned != 0)
        {
            return -1;
        }

        if ((polls[0].Returned & 1) == 0)
        {
            throw new IOException("Guard tunnel poll failed.");
        }

        var count = DarwinNative.Read(_fd, buffer, (nuint)buffer.Length);
        if (count < 0 && Marshal.GetLastPInvokeError() is 4 or 35)
        {
            return 0;
        }

        return count > 0 ? (int)count : throw new IOException("Guard tunnel read failed.");
    }

    public void Dispose()
    {
        var readFd = Interlocked.Exchange(ref _wakeRead, -1);
        var writeFd = Interlocked.Exchange(ref _wakeWrite, -1);
        if (readFd >= 0)
        {
            DarwinNative.Close(readFd);
        }

        if (writeFd >= 0)
        {
            DarwinNative.Close(writeFd);
        }
    }
}

// SECURITY INVARIANT: INV-PERF-GUARD-DRAIN
// Block while idle, reuse one receive buffer and never expose packet contents to the observer.
public sealed class GuardDrainLoop : IDisposable
{
    private readonly IPacketDrainSource _source;
    private readonly Action<long>? _onDropped;
    private readonly TimeProvider _clock;
    private readonly Thread _thread;
    private readonly byte[] _buffer = new byte[4096];
    private volatile bool _stopping;
    private long _dropped;

    public GuardDrainLoop(IPacketDrainSource source, Action<long>? onDropped = null, TimeProvider? clock = null)
    {
        _source = source;
        _onDropped = onDropped;
        _clock = clock ?? TimeProvider.System;
        _thread = new Thread(Drain) { IsBackground = true, Name = "SwitchBoard Guard" };
        _thread.Start();
    }

    public long DroppedPacketCount => Interlocked.Read(ref _dropped);
    public bool IsRunning => _thread.IsAlive;

    private void Drain()
    {
        long pending = 0;
        var last = _clock.GetTimestamp();
        try
        {
            while (!_stopping)
            {
                var count = _source.ReadPacket(_buffer, 250);
                if (count < 0 || count > _buffer.Length)
                {
                    break;
                }

                if (count != 0)
                {
                    Interlocked.Increment(ref _dropped);
                    pending++;
                }

                if (_onDropped is not null && pending != 0 && _clock.GetElapsedTime(last) >= TimeSpan.FromSeconds(1))
                {
                    Notify(pending);
                    pending = 0;
                    last = _clock.GetTimestamp();
                }
            }
        }
        catch (IOException)
        {
            // The owner can observe IsRunning. Never release the guard on a read failure.
        }
        finally
        {
            if (pending != 0)
            {
                Notify(pending);
            }
        }
    }

    private void Notify(long delta)
    {
        try
        {
            _onDropped?.Invoke(delta);
        }
        catch (Exception)
        {
            // An observer cannot interrupt packet disposal.
        }
    }

    public void Dispose()
    {
        _stopping = true;
        if (_source is UtunPacketSource utun)
        {
            utun.SignalStop();
        }

        if (Thread.CurrentThread != _thread)
        {
            _thread.Join();
        }

        if (_source is UtunPacketSource disposable)
        {
            disposable.Dispose();
        }
    }
}
