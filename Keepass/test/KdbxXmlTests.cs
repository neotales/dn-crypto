using System.Text;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class KdbxXmlTests
    {
        [Fact]
        public async Task Import_unknown_meta_subtree_retains_known_fields_and_blocks_save()
        {
            const string xml = "<KeePassFile><Meta><Unknown><Value>data</Value></Unknown><DatabaseName>Vault</DatabaseName></Meta><Root><Group><Name>Root</Name></Group></Root></KeePassFile>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var database = await KdbxXml.ImportAsync(source, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal("Vault", database.Meta.DatabaseName);
            Assert.False(database.FormatState.CanSaveLosslessly);
            await using var destination = new MemoryStream();
            await Assert.ThrowsAsync<KdbxFormatException>(() =>
                KdbxXml.ExportAsync(database, destination, TestContext.Current.CancellationToken));
            Assert.Equal(0, destination.Length);
        }

        [Fact]
        public async Task Import_rejects_unknown_protected_meta_without_inner_stream()
        {
            const string xml = "<KeePassFile><Meta><Unknown><Value Protected=\"True\">AQID</Value></Unknown></Meta></KeePassFile>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            await Assert.ThrowsAsync<KdbxFormatException>(() =>
                KdbxXml.ImportAsync(source, cancellationToken: TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Plain_xml_export_and_import_round_trip_unprotected_values()
        {
            var database = new KeePassDatabase();
            database.Meta.DatabaseName = "Vault";
            database.AddEntry("Entry").Set("Notes", "plain text");
            await using var xml = new MemoryStream();

            await KdbxXml.ExportAsync(database, xml, TestContext.Current.CancellationToken);
            xml.Position = 0;
            var loaded = await KdbxXml.ImportAsync(xml, cancellationToken: TestContext.Current.CancellationToken);

            Assert.Equal("Vault", loaded.Meta.DatabaseName);
            Assert.Equal("plain text", loaded.FindEntry(item => item.Title == "Entry")?.Get("Notes"));
        }

        [Fact]
        public async Task Reader_moves_to_the_expected_root_without_materializing_a_document()
        {
            await using var source = new MemoryStream("<?xml version=\"1.0\"?><KeePassFile><Meta /></KeePassFile>"u8.ToArray());
            using var reader = KdbxXml.CreateReader(source);

            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", TestContext.Current.CancellationToken);

            Assert.Equal(XmlNodeType.Element, reader.NodeType);
            Assert.Equal("KeePassFile", reader.Name);
        }

        [Fact]
        public async Task Reader_rejects_dtds_and_unexpected_roots()
        {
            await using var dtdSource = new MemoryStream("<!DOCTYPE KeePassFile [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><KeePassFile />"u8.ToArray());
            using var dtdReader = KdbxXml.CreateReader(dtdSource);
            await Assert.ThrowsAsync<XmlException>(
                async () => await KdbxXml.MoveToRootAsync(dtdReader, "KeePassFile", TestContext.Current.CancellationToken));

            await using var wrongRootSource = new MemoryStream("<Other />"u8.ToArray());
            using var wrongRootReader = KdbxXml.CreateReader(wrongRootSource);
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                async () => await KdbxXml.MoveToRootAsync(wrongRootReader, "KeePassFile", TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        [Fact]
        public async Task Writer_uses_utf8_without_a_byte_order_mark()
        {
            await using var destination = new MemoryStream();
            await using (var writer = KdbxXml.CreateWriter(destination))
            {
                await writer.WriteStartDocumentAsync();
                await writer.WriteStartElementAsync(null, "KeePassFile", null);
                await writer.WriteEndElementAsync();
                await writer.WriteEndDocumentAsync();
            }

            var output = destination.ToArray();
            Assert.False(output.AsSpan().StartsWith(Encoding.UTF8.Preamble));
            Assert.Contains("KeePassFile", Encoding.UTF8.GetString(output));
        }

        [Fact]
        public async Task Schema_validation_accepts_valid_xml_and_rejects_invalid_xml()
        {
            var fixtures = Path.Combine(AppContext.BaseDirectory, "Fixtures");
            await using var schema = File.OpenRead(Path.Combine(fixtures, "schema", "KDBX_XML.xsd"));
            await using var valid = File.OpenRead(Path.Combine(fixtures, "xml", "minimal.xml"));
            await KdbxXml.ValidateAsync(valid, schema, cancellationToken: TestContext.Current.CancellationToken);

            schema.Position = 0;
            await using var invalid = new MemoryStream("<KeePassFile><Root /><Meta /></KeePassFile>"u8.ToArray());
            await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxXml.ValidateAsync(invalid, schema, cancellationToken: TestContext.Current.CancellationToken).AsTask());
        }
    }
}
