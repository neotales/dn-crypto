using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass.Tests
{

    public sealed class KdbxKdfTests
    {
        [Theory]
        [InlineData(1)]
        [InlineData(10)]
        [InlineData(1000)]
        [InlineData(600_000)]
        public void Aes_kdf_fast_path_matches_reference_loop(int rounds)
        {
            var key = new byte[32];
            var seed = new byte[32];
            Array.Fill(key, (byte)0x11);
            Array.Fill(seed, (byte)0x22);

            var actual = KdbxAes.TransformKey(key, seed, (ulong)rounds);
            var reference = TransformKeyReference(key, seed, (ulong)rounds);

            Assert.Equal(reference, actual);
        }

        [Theory]
        [InlineData(KdbxArgon2Variant.Argon2d)]
        [InlineData(KdbxArgon2Variant.Argon2id)]
        public async Task Argon2_round_trip_preserves_kdf_and_cipher(KdbxArgon2Variant variant)
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Password = "secret";
            var options = new KdbxWriteOptions
            {
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options
                {
                    Variant = variant,
                    MemoryKiB = 1024,
                    Iterations = 1,
                    Parallelism = 1,
                },
            };
            await using var stream = new MemoryStream();

            await KdbxFile.SaveAsync(
                database,
                stream,
                "password".AsMemory(),
                options,
                TestContext.Current.CancellationToken);
            stream.Position = 0;
            var loaded = await KdbxFile.LoadAsync(
                stream,
                "password".AsMemory(),
                TestContext.Current.CancellationToken);
            await using var saved = new MemoryStream();
            await KdbxFile.SaveAsync(
                loaded,
                saved,
                "password".AsMemory(),
                loaded.SourceWriteOptions!,
                TestContext.Current.CancellationToken);

            var header = ReadHeader(saved.ToArray());
            var values = KdbxVariantDictionary.Read(header.KdfParameters, KdbxReadOptions.Default);
            Assert.Equal(
                variant == KdbxArgon2Variant.Argon2id
                    ? "9E298B1956DB4773B23DFC3EC6F0A1E6"
                    : "EF636DDF8C29444B91F7A9A403E30A0C",
                Convert.ToHexString(values["$UUID"].Data));
            Assert.Equal(1UL, BinaryPrimitives.ReadUInt64LittleEndian(values["I"].Data));
            Assert.Equal(1024UL * 1024, BinaryPrimitives.ReadUInt64LittleEndian(values["M"].Data));
            Assert.Equal(1U, BinaryPrimitives.ReadUInt32LittleEndian(values["P"].Data));
        }

        private static byte[] TransformKeyReference(
            ReadOnlySpan<byte> composite,
            ReadOnlySpan<byte> seed,
            ulong rounds)
        {
            var transformed = composite.ToArray();
            using var aes = Aes.Create();
            aes.Key = seed.ToArray();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            using var encryptor = aes.CreateEncryptor();
            for (ulong round = 0; round < rounds; round++)
            {
                encryptor.TransformBlock(transformed, 0, 16, transformed, 0);
                encryptor.TransformBlock(transformed, 16, 16, transformed, 16);
            }

            return SHA256.HashData(transformed);
        }

        private static KdbxOuterHeader ReadHeader(byte[] data)
        {
            return KdbxOuterHeader.Read(data, KdbxReadOptions.Default, out _);
        }
    }
}
