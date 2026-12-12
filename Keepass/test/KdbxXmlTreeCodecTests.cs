using System.Text;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class KdbxXmlTreeCodecTests
    {
        [Theory]
        [InlineData("")]
        [InlineData("\n  ")]
        public async Task Reader_preserves_siblings_after_skipped_elements_and_time_values(string spacing)
        {
            var xml = "<Root><Group>" +
                $"<UnknownGroup/>{spacing}<Name>Root name</Name>{spacing}" +
                $"<Entry><UnknownEntry><Nested/></UnknownEntry>{spacing}" +
                $"<Times><CreationTime>2023-11-14T22:13:20Z</CreationTime>{spacing}" +
                $"<Expires>True</Expires>{spacing}<UsageCount>7</UsageCount></Times>{spacing}" +
                $"<String><Key>Title</Key><Value>After times</Value></String>{spacing}" +
                $"<Binary><Value Ref=\"0\"/>{spacing}<Key>required-name</Key></Binary>" +
                "</Entry></Group><DeletedObjects><DeletedObject>" +
                $"<UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID>{spacing}<DeletionTime>2023-11-14T22:13:20Z</DeletionTime>" +
                "</DeletedObject></DeletedObjects></Root>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());
            using var database = new KeePassDatabase();
            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal("Root name", database.Root.Name);
            var entry = Assert.Single(database.Root.Entries);
            Assert.True(entry.Times.Expires);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), entry.Times.CreationTime);
            Assert.Equal(7UL, entry.Times.UsageCount);
            Assert.Equal("After times", entry.Title);
            Assert.Equal("required-name", Assert.Single(entry.Attachments).Name);
            Assert.Single(database.DeletedObjects);
        }

        [Fact]
        public async Task Tree_writer_preserves_entry_group_and_history_order()
        {
            var database = new KeePassDatabase();
            var entry = database.Root.AddEntry("First");
            entry.Set("Custom", "value");
            entry.AutoType.AddAssociation("Browser", "{USERNAME}{TAB}{PASSWORD}");
            entry.AddHistorySnapshot();
            database.Root.AddGroup("Second");
            database.AddDeletedObject(KdbxUuid.NewRandom(), DateTimeOffset.UnixEpoch);
            await using var stream = new MemoryStream();

            await using (var writer = KdbxXml.CreateWriter(stream))
            {
                await writer.WriteStartDocumentAsync();
                await writer.WriteStartElementAsync(null, "KeePassFile", null);
                await KdbxXmlTreeCodec.WriteRootAsync(writer, database, cancellationToken: TestContext.Current.CancellationToken);
                await writer.WriteEndElementAsync();
                await writer.WriteEndDocumentAsync();
            }

            var xml = Encoding.UTF8.GetString(stream.ToArray());
            Assert.True(xml.IndexOf("<Entry>", StringComparison.Ordinal) < xml.IndexOf("<Group>", xml.IndexOf("<Entry>", StringComparison.Ordinal) + 1, StringComparison.Ordinal));
            Assert.Contains("<History>", xml, StringComparison.Ordinal);
            Assert.Contains("<DeletedObjects>", xml, StringComparison.Ordinal);
            Assert.Contains("<Association>", xml, StringComparison.Ordinal);
        }

        [Fact]
        public async Task Protected_values_round_trip_through_the_inner_stream()
        {
            var database = new KeePassDatabase();
            var entry = database.Root.AddEntry("Entry");
            entry.Set("Password", ProtectedValue.FromText("secret", true));
            entry.Set("Empty", ProtectedValue.FromText(string.Empty, true));
            entry.AddHistorySnapshot();
            await using var stream = new MemoryStream();
            using (var streamWriter = new KdbxChaCha20([1, 2, 3]))
            await using (var writer = KdbxXml.CreateWriter(stream))
            {
                await KdbxXmlTreeCodec.WriteRootAsync(writer, database, streamWriter, cancellationToken: TestContext.Current.CancellationToken);
            }

            stream.Position = 0;
            using var reader = KdbxXml.CreateReader(stream);
            Assert.Equal(XmlNodeType.Element, await reader.MoveToContentAsync());
            var restored = new KeePassDatabase();
            using var streamReader = new KdbxChaCha20([1, 2, 3]);
            await KdbxXmlTreeCodec.ReadRootAsync(reader, restored, streamReader, TestContext.Current.CancellationToken);

            var restoredEntry = Assert.Single(restored.Root.Entries);
            var password = restoredEntry.Fields.Single(field => field.Key == "Password").Value;
            Assert.True(password.IsProtected);
            Assert.Equal("secret", password.RevealText());
            var empty = restoredEntry.Fields.Single(field => field.Key == "Empty").Value;
            Assert.True(empty.IsProtected);
            Assert.Equal(string.Empty, empty.RevealText());
            var historyPassword = Assert.Single(restoredEntry.History).Fields.Single(field => field.Key == "Password").Value;
            Assert.True(historyPassword.IsProtected);
            Assert.Equal("secret", historyPassword.RevealText());
        }

        [Fact]
        public async Task Tree_reader_preserves_nested_groups_ordered_fields_and_history()
        {
            const string xml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><String><Key>Title</Key><Value>Current</Value></String><String><Key>Custom</Key><Value>Value</Value></String><History><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><String><Key>Title</Key><Value>Previous</Value></String></Entry></History></Entry><Group><UUID>ICEiIyQlJicoKSorLC0uLw==</UUID><Name>Child</Name></Group></Group></Root>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());
            var database = new KeePassDatabase();

            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);

            var entry = Assert.Single(database.Root.Entries);
            Assert.Equal("Root", database.Root.Name);
            Assert.Equal(["Title", "Custom"], entry.Fields.Select(field => field.Key));
            Assert.Equal("Previous", Assert.Single(entry.History).Title);
            Assert.Equal("Child", Assert.Single(database.Root.Groups).Name);
        }

        [Fact]
        public async Task Tree_reader_preserves_ordered_custom_data()
        {
            const string xml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><CustomData><Item><Key>group</Key><Value>one</Value></Item></CustomData><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><CustomData><Item><Key>entry</Key><Value>two</Value></Item></CustomData></Entry></Group></Root>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());
            var database = new KeePassDatabase();

            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);

            Assert.Equal("group", Assert.Single(database.Root.CustomData.Items).Key);
            Assert.Equal("entry", Assert.Single(Assert.Single(database.Root.Entries).CustomData.Items).Key);
        }

        [Fact]
        public async Task Tree_reader_preserves_auto_type_associations()
        {
            const string xml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><AutoType><Enabled>True</Enabled><DataTransferObfuscation>1</DataTransferObfuscation><DefaultSequence>{USERNAME}</DefaultSequence><Association><Window>Browser</Window><KeystrokeSequence>{PASSWORD}</KeystrokeSequence></Association></AutoType></Entry></Group></Root>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());
            var database = new KeePassDatabase();

            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);

            var autoType = Assert.Single(database.Root.Entries).AutoType;
            Assert.True(autoType.Enabled);
            Assert.Equal(1, autoType.DataTransferObfuscation);
            Assert.Equal("{USERNAME}", autoType.DefaultSequence);
            Assert.Equal("Browser", Assert.Single(autoType.Associations).Window);
        }

        [Fact]
        public async Task Tree_reader_retains_unresolved_binary_references()
        {
            const string xml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><Binary><Key>file.txt</Key><Value Ref=\"2\" /></Binary></Entry></Group></Root>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());
            var database = new KeePassDatabase();

            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);

            var attachment = Assert.Single(Assert.Single(database.Root.Entries).Attachments);
            Assert.Equal("file.txt", attachment.Name);
            Assert.Equal(2, attachment.BinaryReference);
            Assert.Null(attachment.Binary);
        }
    }
}
