using System.Globalization;
using System.Text;
using SwitchBoard.Machine.MacOS.PropertyLists;
using static SwitchBoard.Machine.MacOS.Tests.Fakes.BinaryPropertyList;

namespace SwitchBoard.Machine.MacOS.Tests.PropertyLists;

/// <summary>
/// Tests that measure the process they run in. They are run one at a time and beside no other test, so that
/// what is measured is theirs.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class MeasuredAlone
{
    public const string Name = "Measured alone";
}

/// <summary>
/// The reader of property lists, held to releasing what the system's library hands it by measuring the process
/// and not by the reader's own count: many thousands of readings of every kind, and a bound on how far the
/// resident set may grow over them.
/// </summary>
/// <remarks>
/// <para>
/// The reader's own count is kept by the same lines that release, so it is zero whether they release or not. The
/// process is what a leak costs: an object the library was never told to release stays in it.
/// </para>
/// <para>
/// A reading takes up to three things from the library: its copy of the bytes, the list it made of them, and,
/// when it made none, the error that says why. Each kind of reading here is sized and repeated so that any one
/// of the three, left unreleased once a reading, grows the process by well over the bound. Measured with each
/// release taken out in turn: the least that any one of them grows a kind by is 38 MiB, and with all three in
/// place no kind grows by 1 MiB. The bound is 16 MiB.
/// </para>
/// </remarks>
[Collection(MeasuredAlone.Name)]
public sealed class PropertyListLeakTests
{
    /// <summary>How far the resident set may grow over one kind of reading. A leak of one object a reading is twice this and more.</summary>
    private const long MostGrowth = 16L * 1024 * 1024;

    private const int Large = 16 * 1024;

    private static readonly PropertyListLimits Limits = new(MostBytes: 64 * 1024, MostDepth: 8, MostValues: 2_000, MostContent: 24 * 1024);

    private static byte[] Xml(string body) => Encoding.UTF8.GetBytes($"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">{body}</plist>");

    private static string Text(int characters) => new('a', characters);

    /// <summary>
    /// Every kind of reading: what is read, what the reader makes of it, and how often it is read. A kind that
    /// holds little is read often, so that the little it could leak adds up to as much as the others. The one
    /// kind the library may refuse by itself or let through to be refused here says both.
    /// </summary>
    private static (string Kind, byte[] Bytes, ReadFault?[] Comes, int Times)[] Readings() =>
    [
        ("a well-formed list in XML", Xml($"<dict><key>held</key><string>{Text(Large)}</string><key>on</key><true/></dict>"), [null], 2_000),
        ("a well-formed binary list", Write(new Dict((new Text("held"), new Data(new byte[Large])), (new Text("on"), new Bool(true)))), [null], 2_000),
        ("a list in XML that is cut short", Xml($"<dict><key>held</key><string>{Text(1024)}</string>")[..900], [ReadFault.NotAPropertyList], 100_000),
        ("a binary list that is cut short", Write(new Dict((new Text("held"), new Data(new byte[1024]))))[..^40], [ReadFault.NotAPropertyList], 100_000),
        ("a list in the old text format", Encoding.UTF8.GetBytes($"{{ held = \"{Text(Large)}\"; }}"), [ReadFault.OldStyle], 2_000),
        ("a list that holds a value of a kind a plain list does not have", Write(new List(new Data(new byte[Large]), new Raw(0x80, 0x07))), [ReadFault.NotAPlainValue, ReadFault.NotAPropertyList], 2_000),
        ("a list nested deeper than is read", Xml(string.Concat(Enumerable.Repeat("<array>", Limits.MostDepth)) + $"<string>{Text(Large)}</string>" + string.Concat(Enumerable.Repeat("</array>", Limits.MostDepth))), [ReadFault.TooDeep], 2_000),
        ("a list with more values than are read", Xml($"<array>{string.Concat(Enumerable.Repeat("<true/>", Limits.MostValues + 500))}</array>"), [ReadFault.TooManyValues], 2_000),
        ("a list with more text than is read", Xml($"<array><string>{Text(Large)}</string><string>{Text(Large)}</string></array>"), [ReadFault.TooMuchContent], 2_000),
        ("a list larger than is handed to the library", Xml($"<string>{Text(Limits.MostBytes)}</string>"), [ReadFault.TooLarge], 2_000),
    ];

    // SECURITY INVARIANT: every reference the library hands over is released on every path, well-formed or
    // refused. What a reading leaves in the process is nothing: read a hundred thousand times, a list that is
    // refused costs what it cost the first time.
    [Fact]
    public void Reading_lists_of_every_kind_many_thousands_of_times_does_not_grow_the_process()
    {
        var reader = new PropertyListReader(Limits);
        var grew = new List<string>();

        foreach (var (kind, bytes, comes, times) in Readings())
        {
            // Read first, so that what a first reading sets up, in the library and in the runtime, is not
            // taken for growth, and so that each kind is seen to be the kind it is said to be.
            Assert.Contains(Read(reader, bytes, times / 4), comes);

            // Once is noise as easily as a leak. A leak grows the process every time it is measured.
            var first = GrowthOver(reader, bytes, times);
            if (first > MostGrowth && GrowthOver(reader, bytes, times) is var second and > MostGrowth)
            {
                grew.Add(string.Create(CultureInfo.InvariantCulture, $"{kind}, read {times} times, grew the process by {first / 1048576.0:F1} MiB and then by {second / 1048576.0:F1} MiB"));
            }
        }

        Assert.True(grew.Count == 0, $"The resident set may grow by {MostGrowth / 1048576} MiB over one kind of reading. It grew by more over: {string.Join("; ", grew)}. Something the system's library handed over is not released.");
        Assert.Equal(0, reader.Outstanding);
    }

    // The measure itself is held: memory that is taken and kept is seen as growth, and by about what was taken.
    // A measure that saw nothing would pass the test above whatever the reader did.
    [Fact]
    public void The_measure_sees_memory_that_is_kept()
    {
        var kept = new List<byte[]>();

        var growth = GrowthOver(() =>
        {
            for (var taken = 0; taken < 64; taken++)
            {
                var megabyte = new byte[1024 * 1024];
                megabyte.AsSpan().Fill(0x5A);
                kept.Add(megabyte);
            }
        });

        Assert.True(growth > 2 * MostGrowth, $"64 MiB were taken and kept, and the process was measured to grow by {growth / 1048576.0:F1} MiB.");
        Assert.Equal(64, kept.Count);
    }

    private static ReadFault? Read(PropertyListReader reader, byte[] bytes, int times)
    {
        ReadFault? refused = null;
        for (var read = 0; read < times; read++)
        {
            var list = reader.Read(bytes);
            refused = list.IsFailure ? list.Error.Fault : null;
        }

        return refused;
    }

    private static long GrowthOver(PropertyListReader reader, byte[] bytes, int times) => GrowthOver(() => Read(reader, bytes, times));

    /// <summary>How far the resident set grew over some work, once what the runtime itself can give back has been given back.</summary>
    private static long GrowthOver(Action work)
    {
        Settle();
        var before = Environment.WorkingSet;

        work();

        Settle();
        return Environment.WorkingSet - before;
    }

    private static void Settle()
    {
        for (var pass = 0; pass < 3; pass++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
    }
}
