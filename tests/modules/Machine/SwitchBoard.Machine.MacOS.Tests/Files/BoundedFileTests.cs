using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.MacOS.Files;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Machine.MacOS.Tests.Fakes;

namespace SwitchBoard.Machine.MacOS.Tests.Files;

/// <summary>A file of this Mac's read as input: a regular file, through no link, and no larger than a limit.</summary>
public sealed class BoundedFileTests : IDisposable
{
    private readonly TemporaryFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void A_regular_file_within_the_limit_is_read_whole()
    {
        var bytes = Enumerable.Range(0, 3000).Select(number => (byte)number).ToArray();
        var file = _folder.Write("made-up.plist", bytes);

        Assert.Equal(bytes, BoundedFile.Read(file, most: 3000).Value);
        Assert.Equal(bytes, BoundedFile.Read(file, most: 1024 * 1024).Value);
        Assert.Empty(BoundedFile.Read(_folder.Write("empty", []), most: 10).Value);
    }

    // SECURITY INVARIANT: a file is read with a size limit. One byte more than the limit, and nothing of it is
    // read: a file cut to fit would be read as whatever its first part happens to say.
    [Fact]
    public void A_file_one_byte_larger_than_the_limit_is_not_read()
    {
        var file = _folder.Write("large", new byte[3001]);

        var read = BoundedFile.Read(file, most: 3000);

        Assert.Equal(ReadFault.TooLarge, read.Error.Fault);
        Assert.Equal("It is larger than the 3000 bytes that are read.", read.Error.Message);
        Assert.Equal(NotReadReason.NotUnderstood, read.Error.Why);
    }

    [Fact]
    public void A_file_that_is_not_there_is_said_to_be_not_there()
    {
        var read = BoundedFile.Read(_folder.File("nothing-here"), most: 100);
        var under = BoundedFile.Read(_folder.File("no-such-folder/file"), most: 100);
        var beneathAFile = BoundedFile.Read(Path.Combine(_folder.Write("a-file", "text"), "beneath"), most: 100);

        Assert.All(new[] { read, under, beneathAFile }, missing =>
        {
            Assert.Equal(ReadFault.NotThere, missing.Error.Fault);
            Assert.Equal(NotReadReason.NotThere, missing.Error.Why);
        });
    }

    // SECURITY INVARIANT: a file is never read through a link. A link to a file that this account may read, and
    // that holds exactly what was expected, is still not read.
    [Fact]
    public void A_file_that_is_a_link_is_not_read()
    {
        var real = _folder.Write("real.plist", Fixtures.LoginWindowXml);
        var link = _folder.File("link.plist");
        File.CreateSymbolicLink(link, real);

        var read = BoundedFile.Read(link, most: 100_000);

        Assert.Equal(ReadFault.Link, read.Error.Fault);
        Assert.Equal("It is a link, or is reached through one, and links are not followed.", read.Error.Message);
        Assert.Equal(NotReadReason.NotUnderstood, read.Error.Why);
        Assert.True(BoundedFile.Read(real, most: 100_000).IsSuccess);
    }

    // Not only in its last part: a real file in a directory that is reached through a link is not read either.
    [Fact]
    public void A_file_reached_through_a_link_anywhere_in_its_path_is_not_read()
    {
        _folder.Write("real-folder/inner/file.plist", Fixtures.LoginWindowXml);
        Directory.CreateSymbolicLink(_folder.File("linked-folder"), _folder.File("real-folder"));

        var through = BoundedFile.Read(_folder.File("linked-folder/inner/file.plist"), most: 100_000);
        var direct = BoundedFile.Read(_folder.File("real-folder/inner/file.plist"), most: 100_000);

        Assert.Equal(ReadFault.Link, through.Error.Fault);
        Assert.True(direct.IsSuccess);
    }

    // The temporary folder of a Mac is itself reached through a link, /var, and is refused as written.
    [Fact]
    public void A_path_through_one_of_the_systems_own_links_is_not_read()
    {
        var file = _folder.Write("file.plist", Fixtures.LoginWindowXml);
        Assert.StartsWith("/private/var/", file, StringComparison.Ordinal);

        Assert.Equal(ReadFault.Link, BoundedFile.Read(file["/private".Length..], most: 100_000).Error.Fault);
        Assert.Equal(ReadFault.Link, BoundedFile.Read("/etc/hosts", most: 100_000).Error.Fault);
    }

    [Fact]
    public void A_dangling_link_is_a_link_and_not_a_missing_file()
    {
        var link = _folder.File("dangling");
        File.CreateSymbolicLink(link, _folder.File("nothing-here"));

        Assert.Equal(ReadFault.Link, BoundedFile.Read(link, most: 100).Error.Fault);
    }

    [Fact]
    public void What_is_not_a_regular_file_is_not_read()
    {
        Directory.CreateDirectory(_folder.File("a-folder"));

        Assert.Equal(ReadFault.NotAFile, BoundedFile.Read(_folder.File("a-folder"), most: 100_000).Error.Fault);
        Assert.Equal(ReadFault.NotAFile, BoundedFile.Read("/dev/null", most: 100_000).Error.Fault);
    }

    // A source that cannot be read is not read: refused by macOS is its own reason, and is not "not there".
    [Fact]
    public void A_file_this_account_may_not_read_is_said_to_be_refused()
    {
        var file = _folder.Write("not-mine-to-read", Fixtures.LoginWindowXml);
        File.SetUnixFileMode(file, UnixFileMode.None);

        var read = BoundedFile.Read(file, most: 100_000);

        Assert.Equal(ReadFault.Refused, read.Error.Fault);
        Assert.Equal(NotReadReason.Refused, read.Error.Why);
        Assert.Equal("macOS refused to open it for the account SwitchBoard runs as.", read.Error.Message);
    }

    [Fact]
    public void A_file_in_a_folder_this_account_may_not_enter_is_said_to_be_refused()
    {
        var file = _folder.Write("closed/file.plist", Fixtures.LoginWindowXml);
        File.SetUnixFileMode(_folder.File("closed"), UnixFileMode.None);

        Assert.Equal(ReadFault.Refused, BoundedFile.Read(file, most: 100_000).Error.Fault);
    }

    // ---- a folder -------------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: a folder is held to what a file is held to. It is there only when it is a real
    // directory that no link leads to, and what is in its place otherwise is said for what it is.
    [Fact]
    public void A_folder_is_there_only_when_it_is_a_real_directory_that_no_link_leads_to()
    {
        var folder = _folder.File("a-folder");
        Directory.CreateDirectory(Path.Combine(folder, "inner"));
        var file = _folder.Write("a-file", "text");
        Directory.CreateSymbolicLink(_folder.File("a-link"), folder);

        Assert.True(BoundedFile.IsAFolder(folder).IsSuccess);
        Assert.True(BoundedFile.IsAFolder(Path.Combine(folder, "inner")).IsSuccess);
        Assert.Equal(ReadFault.NotAFolder, BoundedFile.IsAFolder(file).Error.Fault);
        Assert.Equal("It is not a folder.", BoundedFile.IsAFolder(file).Error.Message);
        Assert.Equal(NotReadReason.NotUnderstood, BoundedFile.IsAFolder(file).Error.Why);
        Assert.Equal(ReadFault.NotAFolder, BoundedFile.IsAFolder("/dev/null").Error.Fault);
        Assert.Equal(ReadFault.NotThere, BoundedFile.IsAFolder(_folder.File("nothing-here")).Error.Fault);
        Assert.Equal(ReadFault.NotThere, BoundedFile.IsAFolder(Path.Combine(file, "beneath")).Error.Fault);
        Assert.Equal(ReadFault.Link, BoundedFile.IsAFolder(_folder.File("a-link")).Error.Fault);
        Assert.Equal(ReadFault.Link, BoundedFile.IsAFolder(_folder.File("a-link/inner")).Error.Fault);
        Assert.Equal(ReadFault.Link, BoundedFile.IsAFolder("/etc").Error.Fault);

        File.SetUnixFileMode(folder, UnixFileMode.None);
        Assert.Equal(ReadFault.Refused, BoundedFile.IsAFolder(folder).Error.Fault);
        Assert.Equal(ReadFault.Refused, BoundedFile.IsAFolder(Path.Combine(folder, "inner")).Error.Fault);
    }

    // ---- a property list in a file ------------------------------------------------------------------------------

    [Fact]
    public void A_property_list_in_a_file_is_read_through_both_bounds()
    {
        var files = new PropertyListFile(new PropertyListReader(PropertyListLimits.Default));

        var fromXml = files.ReadDictionary(_folder.Write("login.xml.plist", Fixtures.LoginWindowXml));
        var fromBinary = files.ReadDictionary(_folder.Write("login.bin.plist", Fixtures.LoginWindowBinary));

        Assert.False(Assert.IsType<PropertyListBoolean>(fromXml.Value["GuestEnabled"]).Value);
        Assert.False(Assert.IsType<PropertyListBoolean>(fromBinary.Value["GuestEnabled"]).Value);
    }

    [Fact]
    public void A_file_too_large_for_the_reader_is_refused_before_any_of_it_is_parsed()
    {
        var reader = new PropertyListReader(new PropertyListLimits(MostBytes: 200, MostDepth: 8, MostValues: 100, MostContent: 1000));
        var files = new PropertyListFile(reader);

        var read = files.Read(_folder.Write("login.plist", Fixtures.LoginWindowXml));

        Assert.Equal(ReadFault.TooLarge, read.Error.Fault);
        Assert.Equal(0, reader.Outstanding);
    }

    [Fact]
    public void A_file_that_holds_a_list_that_is_no_dictionary_is_refused_where_a_dictionary_is_read()
    {
        var files = new PropertyListFile(new PropertyListReader(PropertyListLimits.Default));
        var file = _folder.Write("array.plist", "<plist version=\"1.0\"><array><true/></array></plist>");

        Assert.IsType<PropertyListArray>(files.Read(file).Value);
        Assert.Equal(ReadFault.NotAPlainValue, files.ReadDictionary(file).Error.Fault);
        Assert.Equal(ReadFault.Link, files.ReadDictionary("/etc/hosts").Error.Fault);
        Assert.Equal(ReadFault.NotThere, files.ReadDictionary(_folder.File("nothing-here")).Error.Fault);
        Assert.Equal(ReadFault.NotAPropertyList, files.ReadDictionary(_folder.Write("words.plist", "<html>not a list</html>")).Error.Fault);
    }
}
