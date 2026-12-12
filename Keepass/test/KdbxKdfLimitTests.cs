using System.Buffers.Binary;
using System.Diagnostics;

namespace Neotales.KeePass.Tests
{

    public sealed class KdbxKdfLimitTests
    {
        [Fact]
        public void Argon2_memory_does_not_depend_on_decompressed_limit()
        {
            var options = new KdbxReadOptions { MaxDecompressedBytes = 64 * 1024 };
            var key = KdbxArgon2.Derive(true, "synthetic"u8, "12345678"u8, 1, 128, 1, options);
            Assert.Equal(32, key.Length);
        }

        [Fact]
        public void Default_decompression_limit_allows_128_mib_argon2()
        {
            var key = KdbxArgon2.Derive(true, "synthetic"u8, "12345678"u8, 1, 128 * 1024, 1, KdbxReadOptions.Default);
            Assert.Equal(32, key.Length);
        }

        [Fact]
        public void Argon2_lane_and_combined_work_limits_fail_closed()
        {
            var laneLimit = new KdbxReadOptions { MaxArgon2Lanes = 1 };
            var workLimit = new KdbxReadOptions { MaxArgon2WorkKilobytesTimesIterations = 255 };
            var lanes = Assert.Throws<KdbxFormatException>(() =>
                KdbxArgon2.Derive(true, "synthetic"u8, "12345678"u8, 1, 32, 2, laneLimit));
            var work = Assert.Throws<KdbxFormatException>(() =>
                KdbxArgon2.Derive(true, "synthetic"u8, "12345678"u8, 2, 128, 1, workLimit));
            Assert.Equal(KdbxFailureKind.ResourceLimit, lanes.Kind);
            Assert.Equal(KdbxFailureKind.ResourceLimit, work.Kind);
        }

        [Fact]
        public async Task Block_count_limits_both_payload_formats()
        {
            var token = TestContext.Current.CancellationToken;
            var options = new KdbxReadOptions { MaxBlocks = 1 };
            byte[] payload = [1, 2];
            await using var input = new MemoryStream(payload);
            await using var hashed = new MemoryStream();
            await KdbxHashedBlocks.WriteAsync(hashed, input, 1, token);
            hashed.Position = 0;
            using var hashedReader = KdbxHashedBlocks.CreateReadStream(hashed, options);
            await using var sink = new MemoryStream();
            var hashedFailure = await Assert.ThrowsAsync<KdbxFormatException>(() => hashedReader.CopyToAsync(sink, token));
            Assert.Equal(KdbxFailureKind.ResourceLimit, hashedFailure.Kind);

            var key = new byte[64];
            var framed = KdbxHmacBlocks.Write(payload, key, 1);
            var failure = Assert.Throws<KdbxFormatException>(() => KdbxHmacBlocks.Read(framed, key, options));
            Assert.Equal(KdbxFailureKind.ResourceLimit, failure.Kind);
            await using var hmacStream = new MemoryStream(framed);
            using var hmacReader = KdbxHmacBlocks.CreateReadStream(hmacStream, key, options);
            await using var streamSink = new MemoryStream();
            var streamFailure = await Assert.ThrowsAsync<KdbxFormatException>(() => hmacReader.CopyToAsync(streamSink, token));
            Assert.Equal(KdbxFailureKind.ResourceLimit, streamFailure.Kind);
            await using var hmacInput = new MemoryStream(framed);
            await using var hmacOutput = new MemoryStream();
            var asyncFailure = await Assert.ThrowsAsync<KdbxFormatException>(() => KdbxHmacBlocks.ReadAsync(hmacInput, hmacOutput, key, options, token));
            Assert.Equal(KdbxFailureKind.ResourceLimit, asyncFailure.Kind);
        }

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

            var limitedMemory = new KdbxReadOptions { MaxArgon2MemoryBytes = 64 * 1024 };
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
                KdbxReadOptions.Default.MaxArgon2MemoryBytes);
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
