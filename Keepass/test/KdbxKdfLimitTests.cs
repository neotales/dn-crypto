using System.Buffers.Binary;
using System.Diagnostics;

namespace Neotales.KeePass.Tests
{

    public sealed class KdbxKdfLimitTests
    {
        [Fact]
        public async Task Default_aes_ceiling_rejects_a_crafted_header_before_expensive_work()
        {
            await using var file = await CreateVaultAsync(1);
            var bytes = file.ToArray();
            var header = KdbxOuterHeader.Read(bytes, KdbxReadOptions.Default, out _);
            var values = KdbxVariantDictionary.Read(
                header.KdfParameters,
                KdbxReadOptions.Default);
            var excessive = new byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64LittleEndian(
                excessive,
                KdbxReadOptions.Default.MaxKdfRounds + 1);
            var offset = FindSequence(
                bytes.AsSpan(),
                values["R"].Data.AsSpan());
            Assert.True(offset >= 0);
            excessive.CopyTo(bytes.AsSpan(offset));

            using var corrupted = new MemoryStream(bytes);
            var stopwatch = Stopwatch.StartNew();
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.LoadAsync(
                    corrupted,
                    "password".AsMemory(),
                    TestContext.Current.CancellationToken));
            stopwatch.Stop();

            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
            Assert.True(
                stopwatch.Elapsed < TimeSpan.FromSeconds(2),
                "The rejected header spent time in key derivation.");
        }

        [Fact]
        public async Task Exact_aes_ceiling_and_a_higher_caller_ceiling_are_accepted()
        {
            await using var file = await CreateVaultAsync(1);
            file.Position = 0;
            var exactOptions = new KdbxReadOptions { MaxKdfRounds = 1 };
            using (var exact = await KdbxFile.LoadAsync(
                       file,
                       "password".AsMemory(),
                       exactOptions,
                       TestContext.Current.CancellationToken))
            {
                Assert.NotNull(exact.FindEntry(entry => entry.Title == "Entry"));
            }

            file.Position = 0;
            var higherOptions = new KdbxReadOptions { MaxKdfRounds = 2 };
            using var higher = await KdbxFile.LoadAsync(
                file,
                "password".AsMemory(),
                higherOptions,
                TestContext.Current.CancellationToken);
            Assert.NotNull(higher.FindEntry(entry => entry.Title == "Entry"));
        }

        [Fact]
        public void Argon2_iteration_and_memory_ceilings_fail_closed()
        {
            var defaultOptions = new KdbxReadOptions();

            var excessiveIterations = Assert.Throws<KdbxFormatException>(
                () => KdbxArgon2.Derive(
                    true,
                    "password"u8,
                    "1234567890123456"u8,
                    defaultOptions.MaxArgon2Iterations + 1,
                    8,
                    1,
                    defaultOptions));
            Assert.Equal(KdbxFailureKind.ResourceLimit, excessiveIterations.Kind);

            var limitedMemory = new KdbxReadOptions { MaxDecompressedBytes = 64 * 1024 };
            var excessiveMemory = Assert.Throws<KdbxFormatException>(
                () => KdbxArgon2.Derive(
                    true,
                    "password"u8,
                    "1234567890123456"u8,
                    1,
                    128,
                    1,
                    limitedMemory));
            Assert.Equal(KdbxFailureKind.ResourceLimit, excessiveMemory.Kind);
        }

        [Fact]
        public async Task KeePass_xc_argon2_defaults_are_below_the_read_ceilings()
        {
            var options = new KdbxWriteOptions
            {
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options(),
            };
            Assert.True(
                (ulong)options.Argon2!.Iterations <=
                KdbxReadOptions.Default.MaxArgon2Iterations);
            Assert.True(
                (long)options.Argon2.MemoryKiB * 1024 <=
                KdbxReadOptions.Default.MaxDecompressedBytes);
            Assert.True(KdbxReadOptions.Default.MaxKdfRounds >= 600_000UL);

            await using var file = new MemoryStream();
            using var database = new KeePassDatabase();
            database.AddEntry("Entry");
            await KdbxFile.SaveAsync(
                database,
                file,
                "password".AsMemory(),
                options,
                TestContext.Current.CancellationToken);
            file.Position = 0;
            using var loaded = await KdbxFile.LoadAsync(
                file,
                "password".AsMemory(),
                TestContext.Current.CancellationToken);
            Assert.NotNull(loaded);
        }

        private static async Task<MemoryStream> CreateVaultAsync(int rounds)
        {
            var file = new MemoryStream();
            using var database = new KeePassDatabase();
            database.AddEntry("Entry");
            await KdbxFile.SaveAsync(
                database,
                file,
                "password".AsMemory(),
                rounds,
                TestContext.Current.CancellationToken);
            file.Position = 0;
            return file;
        }

        private static int FindSequence(ReadOnlySpan<byte> source, ReadOnlySpan<byte> value)
        {
            for (var offset = 0; offset <= source.Length - value.Length; offset++)
            {
                if (source.Slice(offset, value.Length).SequenceEqual(value))
                {
                    return offset;
                }
            }

            return -1;
        }
    }
}
