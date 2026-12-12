using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;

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

        private static async Task WriteKdbx3Async(
            KeePassDatabase database,
            Stream destination,
            string password,
            CancellationToken cancellationToken)
        {
            var masterSeed = RandomNumberGenerator.GetBytes(32);
            var transformSeed = RandomNumberGenerator.GetBytes(32);
            var iv = RandomNumberGenerator.GetBytes(16);
            var protectedKey = RandomNumberGenerator.GetBytes(32);
            var startBytes = RandomNumberGenerator.GetBytes(32);
            const ulong rounds = 10;

            await using var xml = new MemoryStream();
            await KdbxXml.ExportAsync(database, xml, cancellationToken);
            xml.Position = 0;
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
