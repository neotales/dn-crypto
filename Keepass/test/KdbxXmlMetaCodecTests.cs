using System.Text;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class KdbxXmlMetaCodecTests
    {
        [Fact]
        public async Task Unknown_meta_protected_values_advance_the_same_stream_as_following_entry()
        {
            byte[] key = [1, 2, 3];
            var first = "hidden one"u8.ToArray();
            var second = "hidden two"u8.ToArray();
            var known = "known value"u8.ToArray();
            using (var encryptor = new KdbxChaCha20(key))
            {
                encryptor.Transform(first);
                encryptor.Transform(second);
                encryptor.Transform(known);
            }

            var xml = "<KeePassFile><Meta><Plugin><Nested>" +
                $"<Value Protected=\"True\">{Convert.ToBase64String(first)}</Value>" +
                $"<Value Protected=\"True\">{Convert.ToBase64String(second)}</Value>" +
                "</Nested></Plugin><DatabaseName>Vault</DatabaseName></Meta><Root><Group><Entry><String>" +
                $"<Key>Secret</Key><Value Protected=\"True\">{Convert.ToBase64String(known)}</Value>" +
                "</String></Entry></Group></Root></KeePassFile>";
            await using var source = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(source);
            using var database = new KeePassDatabase();
            using var decryptor = new KdbxChaCha20(key);
            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", TestContext.Current.CancellationToken);
            Assert.True(await reader.ReadAsync());
            database.Meta = await KdbxXmlMetaCodec.ReadForDatabaseAsync(reader, database, decryptor, KdbxReadOptions.Default, TestContext.Current.CancellationToken);
            Assert.True(await reader.ReadAsync());
            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, decryptor, TestContext.Current.CancellationToken);

            Assert.Equal("Vault", database.Meta.DatabaseName);
            Assert.Equal("known value", Assert.Single(database.Root.Entries).Get("Secret"));
            Assert.False(database.FormatState.CanSaveLosslessly);
            await using var output = new MemoryStream();
            await Assert.ThrowsAsync<KdbxFormatException>(() =>
                KdbxFile.SaveAsync(database, output, "test password".AsMemory(), 10, TestContext.Current.CancellationToken));
            Assert.Equal(0, output.Length);
        }

        [Fact]
        public async Task Meta_round_trips_all_supported_state()
        {
            var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var id = KdbxUuid.ParseBase64("AQIDBAUGBwgJCgsMDQ4PEA==");
            var meta = new KeePassMeta
            {
                Generator = "Fixture",
                DatabaseName = "Vault",
                DatabaseDescription = "Description",
                DatabaseNameChanged = time,
                Color = KdbxColor.Parse("#A0B1C2"),
                MasterKeyChangeForceOnce = true,
                RecycleBinUuid = id,
                HistoryMaxItems = 42,
            };
            meta.MemoryProtection.ProtectNotes = true;
            meta.CustomData.Set("first", "one", time);
            meta.CustomData.Set("second", "two");
            meta.AddCustomIcon(id, [1, 2, 3], "fixture", time);
            meta.AddLegacyBinary([4, 5]);

            await using var stream = new MemoryStream();
            await using (var writer = KdbxXml.CreateWriter(stream))
            {
                await writer.WriteStartDocumentAsync();
                await writer.WriteStartElementAsync(null, "KeePassFile", null);
                await KdbxXmlMetaCodec.WriteAsync(writer, meta, cancellationToken: TestContext.Current.CancellationToken);
                await writer.WriteEndElementAsync();
                await writer.WriteEndDocumentAsync();
            }

            stream.Position = 0;
            using var reader = KdbxXml.CreateReader(stream);
            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", TestContext.Current.CancellationToken);
            Assert.True(await reader.ReadAsync());
            var loaded = await KdbxXmlMetaCodec.ReadAsync(reader, TestContext.Current.CancellationToken);

            Assert.Equal("Fixture", loaded.Generator);
            Assert.Equal("Vault", loaded.DatabaseName);
            Assert.Equal(KdbxColor.Parse("#A0B1C2"), loaded.Color);
            Assert.True(loaded.MasterKeyChangeForceOnce);
            Assert.True(loaded.MemoryProtection.ProtectNotes);
            Assert.Equal(["first", "second"], loaded.CustomData.Items.Select(item => item.Key));
            Assert.Equal([1, 2, 3], Assert.Single(loaded.CustomIcons).Data.ToArray());
            Assert.Equal([4, 5], Assert.Single(loaded.LegacyBinaries).ToArray());
        }

        [Fact]
        public async Task Meta_reader_rejects_unknown_direct_elements()
        {
            await using var source = new MemoryStream("<Meta><Unknown /></Meta>"u8.ToArray());
            using var reader = KdbxXml.CreateReader(source);
            Assert.True(await reader.ReadAsync());

            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                async () => await KdbxXmlMetaCodec.ReadAsync(reader, TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.Unsupported, exception.Kind);
        }

        [Fact]
        public async Task Meta_reads_and_writes_kdbx4_base64_timestamps()
        {
            var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var meta = new KeePassMeta { DatabaseNameChanged = time };
            await using var stream = new MemoryStream();
            await using (var writer = KdbxXml.CreateWriter(stream))
            {
                await writer.WriteStartDocumentAsync();
                await writer.WriteStartElementAsync(null, "KeePassFile", null);
                await KdbxXmlMetaCodec.WriteAsync(writer, meta, base64Timestamps: true, cancellationToken: TestContext.Current.CancellationToken);
                await writer.WriteEndElementAsync();
                await writer.WriteEndDocumentAsync();
            }

            Assert.DoesNotContain(time.ToString("O"), System.Text.Encoding.UTF8.GetString(stream.ToArray()));

            stream.Position = 0;
            using var reader = KdbxXml.CreateReader(stream);
            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", TestContext.Current.CancellationToken);
            Assert.True(await reader.ReadAsync());
            var loaded = await KdbxXmlMetaCodec.ReadAsync(reader, TestContext.Current.CancellationToken);

            Assert.Equal(time, loaded.DatabaseNameChanged);
        }
    }
}
