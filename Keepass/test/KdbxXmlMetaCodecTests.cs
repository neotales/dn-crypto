using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class KdbxXmlMetaCodecTests
    {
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
