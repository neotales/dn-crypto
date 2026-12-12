using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class Kdbx3Tests
    {
        private static readonly byte[] aesCipherUuid =
            Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");

        [Fact]
        public async Task Load_reads_kdbx3_hashed_blocks_and_xml()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Legacy").Set("Notes", "kdbx3");
            await using var kdbx = new MemoryStream();
            await WriteKdbx3Async(database, kdbx, "password", TestContext.Current.CancellationToken);
            kdbx.Position = 0;

            var loaded = await KdbxFile.LoadAsync(kdbx, "password".AsMemory(), TestContext.Current.CancellationToken);

            Assert.Equal("kdbx3", loaded.FindEntry(item => item.Title == "Legacy")?.Get("Notes"));
            Assert.Equal(KdbxInnerRandomStreamId.Salsa20, loaded.FormatState.InnerRandomStreamId);
        }

        [Fact]
        public async Task Load_rejects_kdbx3_with_wrong_password()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Legacy");
            await using var kdbx = new MemoryStream();
            await WriteKdbx3Async(database, kdbx, "password", TestContext.Current.CancellationToken);
            kdbx.Position = 0;

            await Assert.ThrowsAsync<CryptographicException>(() => KdbxFile.LoadAsync(kdbx, "wrong".AsMemory(), TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Load_resolves_shuffled_compressed_and_uncompressed_binaries_in_entries_and_history()
        {
            var compressed = Compress([4, 5, 6, 7]);
            var binaries = $"<Binary ID=\"1\" Compressed=\"True\">{Convert.ToBase64String(compressed)}</Binary>" +
                "<Binary ID=\"0\">AQID</Binary>";
            const string entry = "<Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID>" +
                "<Binary><Key>current</Key><Value Ref=\"0\"/></Binary>" +
                "<History><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID>" +
                "<Binary><Key>history</Key><Value Ref=\"1\"/></Binary>" +
                "</Entry></History></Entry>";
            using var database = await LoadXmlAsync(binaries, entry);
            Assert.Equal(2, database.BinaryPool.Records.Count);
            var loaded = Assert.Single(database.Root.Entries);
            var current = Assert.Single(loaded.Attachments);
            var history = Assert.Single(Assert.Single(loaded.History).Attachments);
            var first = new byte[current.Binary!.Length];
            var second = new byte[history.Binary!.Length];
            current.Binary.CopyTo(first);
            history.Binary.CopyTo(second);
            Assert.Equal(new byte[] { 1, 2, 3 }, first);
            Assert.Equal(new byte[] { 4, 5, 6, 7 }, second);
        }

        [Theory]
        [InlineData("<Binary ID=\"0\">AQ==</Binary><Binary ID=\"0\">Ag==</Binary>")]
        [InlineData("<Binary ID=\"x\">AQ==</Binary>")]
        [InlineData("<Binary ID=\"0\">not base64</Binary>")]
        [InlineData("<Binary ID=\"0\" Compressed=\"True\">AQID</Binary>")]
        public async Task Load_rejects_malformed_legacy_binaries(string binaries)
        {
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() => LoadXmlAsync(binaries, string.Empty));
            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        [Fact]
        public async Task Load_rejects_missing_legacy_binary_reference()
        {
            const string entry = "<Entry><Binary><Key>missing</Key><Value Ref=\"1\"/></Binary></Entry>";
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() => LoadXmlAsync("<Binary ID=\"0\">AQ==</Binary>", entry));
            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task Load_rejects_legacy_binary_over_limit(bool compressed)
        {
            byte[] data = [1, 2, 3, 4, 5];
            var encoded = Convert.ToBase64String(compressed ? Compress(data) : data);
            var binaries = $"<Binary ID=\"0\" Compressed=\"{compressed}\">{encoded}</Binary>";
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() =>
                LoadXmlAsync(binaries, string.Empty, new KdbxReadOptions { MaxAttachmentBytes = 4 }));
            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_rejects_total_legacy_binary_bytes_over_limit()
        {
            const string binaries = "<Binary ID=\"0\">AQI=</Binary><Binary ID=\"1\">AwQ=</Binary>";
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() =>
                LoadXmlAsync(binaries, string.Empty, new KdbxReadOptions { MaxTotalBinaryBytes = 3 }));
            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_resolves_gapped_binary_ids()
        {
            const string binaries = "<Binary ID=\"9\">CQ==</Binary><Binary ID=\"3\">Aw==</Binary>";
            const string entry = "<Entry><Binary><Key>file</Key><Value Ref=\"9\"/></Binary></Entry>";
            using var database = await LoadXmlAsync(binaries, entry);
            var record = Assert.Single(Assert.Single(database.Root.Entries).Attachments).Binary!;
            var bytes = new byte[record.Length];
            record.CopyTo(bytes);
            Assert.Equal(new byte[] { 9 }, bytes);
        }

        [Fact]
        public async Task Load_rejects_total_limit_across_binary_elements()
        {
            const string binaries = "<Binary ID=\"0\">AQI=</Binary></Binaries><Binaries><Binary ID=\"1\">AwQ=</Binary>";
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() =>
                LoadXmlAsync(binaries, string.Empty, new KdbxReadOptions { MaxTotalBinaryBytes = 3 }));
            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_appends_binary_elements_and_resolves_ids()
        {
            const string binaries = "<Binary ID=\"8\">CA==</Binary><Binary ID=\"3\">Aw==</Binary></Binaries><Binaries><Binary ID=\"1\">AQ==</Binary>";
            const string entry = "<Entry><Binary><Key>file</Key><Value Ref=\"1\"/></Binary></Entry>";
            using var database = await LoadXmlAsync(binaries, entry);
            Assert.Equal(3, database.BinaryPool.Records.Count);
            var record = Assert.Single(Assert.Single(database.Root.Entries).Attachments);
            Assert.Equal(2, record.BinaryReference);
            var bytes = new byte[record.Binary!.Length];
            record.Binary.CopyTo(bytes);
            Assert.Equal(new byte[] { 1 }, bytes);
        }

        [Fact]
        public async Task Load_rejects_duplicate_id_across_binary_elements()
        {
            const string binaries = "<Binary ID=\"4\">AQ==</Binary></Binaries><Binaries><Binary ID=\"4\">Ag==</Binary>";
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() => LoadXmlAsync(binaries, string.Empty));
            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        [Fact]
        public async Task Meta_rejects_count_limit_across_binary_elements()
        {
            const int limit = 1 << 20;
            var xml = new StringBuilder("<Meta><Binaries>");
            for (var id = 0; id < limit; id++)
            {
                if (id == limit / 2)
                    xml.Append("</Binaries><Binaries>");
                xml.Append("<Binary ID=\"").Append(id).Append("\"></Binary>");
            }

            xml.Append("</Binaries><Binaries><Binary ID=\"").Append(limit).Append("\"></Binary></Binaries></Meta>");
            using var reader = XmlReader.Create(new StringReader(xml.ToString()), new XmlReaderSettings { Async = true });
            Assert.True(await reader.ReadAsync());
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(async () =>
                await KdbxXmlMetaCodec.ReadAsync(reader, TestContext.Current.CancellationToken));
            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_resolves_unsigned_legacy_id()
        {
            const string binaries = "<Binary ID=\"4294967295\">AQ==</Binary>";
            const string entry = "<Entry><Binary><Key>file</Key><Value Ref=\"4294967295\"/></Binary></Entry>";
            using var database = await LoadXmlAsync(binaries, entry);
            Assert.Equal(0, Assert.Single(Assert.Single(database.Root.Entries).Attachments).BinaryReference);
        }

        [Fact]
        public async Task Load_protected_legacy_binary_keeps_following_entry_stream_aligned()
        {
            byte[] key = [1, 2, 3, 4];
            byte[] binary = [5, 6, 7];
            var value = "following field"u8.ToArray();
            using (var stream = new KdbxSalsa20(key))
            {
                stream.Transform(binary);
                stream.Transform(value);
            }

            var binaries = $"<Binary ID=\"0\" Protected=\"True\">{Convert.ToBase64String(binary)}</Binary>";
            var entry = "<Entry><Binary><Key>file</Key><Value Ref=\"0\"/></Binary>" +
                $"<String><Key>Secret</Key><Value Protected=\"True\">{Convert.ToBase64String(value)}</Value></String></Entry>";
            using var database = await LoadXmlAsync(binaries, entry, innerKey: key);
            var loaded = Assert.Single(database.Root.Entries);
            Assert.Equal("following field", loaded.Get("Secret"));
            var attachment = Assert.Single(loaded.Attachments);
            Assert.True(attachment.Binary!.IsProtected);
            var bytes = new byte[attachment.Binary.Length];
            attachment.Binary.CopyTo(bytes);
            Assert.Equal(new byte[] { 5, 6, 7 }, bytes);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        public async Task Load_rejects_truncated_compressed_legacy_binary(int removedBytes)
        {
            var compressed = Compress([1, 2, 3]);
            var encoded = Convert.ToBase64String(compressed.AsSpan(0, compressed.Length - removedBytes));
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(() =>
                LoadXmlAsync($"<Binary ID=\"0\" Compressed=\"True\">{encoded}</Binary>", string.Empty));
            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        private static async Task<KeePassDatabase> LoadXmlAsync(string binaries, string entry, KdbxReadOptions? options = null, byte[]? innerKey = null)
        {
            var document = $"<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root><Group>{entry}</Group></Root></KeePassFile>";
            await using var xml = new MemoryStream(Encoding.UTF8.GetBytes(document));
            await using var kdbx = new MemoryStream();
            await WriteKdbx3XmlAsync(xml, kdbx, "password", TestContext.Current.CancellationToken, innerKey);
            kdbx.Position = 0;
            return await KdbxFile.LoadAsync(kdbx, "password".AsMemory(), options ?? KdbxReadOptions.Default, TestContext.Current.CancellationToken);
        }

        private static byte[] Compress(byte[] data)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, true))
                gzip.Write(data);
            return output.ToArray();
        }

        private static async Task WriteKdbx3Async(
            KeePassDatabase database,
            Stream destination,
            string password,
            CancellationToken cancellationToken)
        {
            await using var xml = new MemoryStream();
            await KdbxXml.ExportAsync(database, xml, cancellationToken);
            xml.Position = 0;
            await WriteKdbx3XmlAsync(xml, destination, password, cancellationToken);
        }

        private static async Task WriteKdbx3XmlAsync(
            Stream xml,
            Stream destination,
            string password,
            CancellationToken cancellationToken,
            byte[]? innerKey = null)
        {
            var masterSeed = RandomNumberGenerator.GetBytes(32);
            var transformSeed = RandomNumberGenerator.GetBytes(32);
            var iv = RandomNumberGenerator.GetBytes(16);
            var protectedKey = innerKey ?? RandomNumberGenerator.GetBytes(32);
            var startBytes = RandomNumberGenerator.GetBytes(32);
            const ulong rounds = 10;

            await using var compressed = new MemoryStream();
            await using (var gzip = new GZipStream(compressed, CompressionLevel.SmallestSize, true))
            {
                await xml.CopyToAsync(gzip, cancellationToken);
            }

            compressed.Position = 0;
            await using var hashed = new MemoryStream();
            await KdbxHashedBlocks.WriteAsync(hashed, compressed, 1024, cancellationToken);
            var payload = new byte[32 + hashed.Length];
            startBytes.CopyTo(payload, 0);
            hashed.ToArray().CopyTo(payload, 32);

            using var passwordKey = new KdbxPasswordCredential(password);
            var composite = SHA256.HashData(passwordKey.GetKeyComponent());
            var transformed = KdbxAes.TransformKey(composite, transformSeed, rounds);
            var cipherKey = SHA256.HashData(Concat(masterSeed, transformed));
            var encrypted = KdbxAes.EncryptCbc(payload, cipherKey, iv);

            destination.Write(CreateKdbx3Header(masterSeed, transformSeed, rounds, iv, protectedKey, startBytes));
            await destination.WriteAsync(encrypted, cancellationToken);
            CryptographicOperations.ZeroMemory(composite);
            CryptographicOperations.ZeroMemory(transformed);
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(payload);
        }

        private static byte[] CreateKdbx3Header(
            byte[] masterSeed,
            byte[] transformSeed,
            ulong rounds,
            byte[] iv,
            byte[] protectedKey,
            byte[] startBytes)
        {
            using var stream = new MemoryStream();
            WriteUInt32(stream, 0x9AA2D903);
            WriteUInt32(stream, 0xB54BFB67);
            WriteUInt32(stream, 0x00030001);
            WriteField(stream, 2, aesCipherUuid);
            WriteField(stream, 3, UInt32Bytes(1));
            WriteField(stream, 4, masterSeed);
            WriteField(stream, 5, transformSeed);
            WriteField(stream, 6, UInt64Bytes(rounds));
            WriteField(stream, 7, iv);
            WriteField(stream, 8, protectedKey);
            WriteField(stream, 9, startBytes);
            WriteField(stream, 10, UInt32Bytes(2));
            WriteField(stream, 0, []);
            return stream.ToArray();
        }

        private static void WriteField(Stream stream, byte id, ReadOnlySpan<byte> value)
        {
            stream.WriteByte(id);
            Span<byte> length = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(length, (ushort)value.Length);
            stream.Write(length);
            stream.Write(value);
        }

        private static void WriteUInt32(Stream stream, uint value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            stream.Write(bytes);
        }

        private static byte[] UInt32Bytes(uint value)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            return bytes;
        }

        private static byte[] UInt64Bytes(ulong value)
        {
            var bytes = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(bytes, value);
            return bytes;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            var length = 0;
            foreach (var part in parts)
                length += part.Length;
            var result = new byte[length];
            var offset = 0;
            foreach (var part in parts)
            {
                part.CopyTo(result, offset);
                offset += part.Length;
            }

            return result;
        }
    }
}
