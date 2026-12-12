using System.Buffers.Binary;
using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.KeePass.Tests
{
    public class KdbxSavePreservationTests
    {
        [Fact]
        public void Argon2_write_options_accept_non_mebibyte_memory()
        {
            var options = new KdbxArgon2Options { MemoryKiB = 516, Iterations = 1, Parallelism = 1 };
            options.Validate();
        }

        [Fact]
        public async Task Default_save_preserves_loaded_argon2_parameters()
        {
            using var original = new KeePassDatabase();
            original.AddEntry("Entry");
            await using var input = new MemoryStream();
            var options = new KdbxWriteOptions
            {
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options { Variant = KdbxArgon2Variant.Argon2id, MemoryKiB = 8192, Iterations = 3, Parallelism = 1 },
                Cipher = KdbxOuterCipher.ChaCha20,
                Compression = KdbxCompression.None,
            };
            await KdbxFile.SaveAsync(original, input, "synthetic password".AsMemory(), options, TestContext.Current.CancellationToken);
            input.Position = 0;
            using var database = await KdbxFile.LoadAsync(input, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            await using var output = new MemoryStream();
            await KdbxFile.SaveAsync(database, output, "synthetic password".AsMemory(), cancellationToken: TestContext.Current.CancellationToken);
            var sourceHeader = KdbxOuterHeader.Read(input.ToArray(), KdbxReadOptions.Default, out _);
            var resultHeader = KdbxOuterHeader.Read(output.ToArray(), KdbxReadOptions.Default, out _);
            var sourceKdf = KdbxVariantDictionary.Read(sourceHeader.KdfParameters, KdbxReadOptions.Default);
            var resultKdf = KdbxVariantDictionary.Read(resultHeader.KdfParameters, KdbxReadOptions.Default);
            Assert.NotEqual(sourceKdf["S"].Data, resultKdf["S"].Data);
            output.Position = 0;
            using var reloaded = await KdbxFile.LoadAsync(output, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Argon2, reloaded.SourceWriteOptions!.Kdf);
            Assert.Equal(KdbxArgon2Variant.Argon2id, reloaded.SourceWriteOptions.Argon2!.Variant);
            Assert.Equal(8192, reloaded.SourceWriteOptions.Argon2.MemoryKiB);
            Assert.Equal(3, reloaded.SourceWriteOptions.Argon2.Iterations);
            Assert.Equal(1, reloaded.SourceWriteOptions.Argon2.Parallelism);
            Assert.Equal(KdbxOuterCipher.ChaCha20, reloaded.SourceWriteOptions.Cipher);
            Assert.Equal(KdbxCompression.None, reloaded.SourceWriteOptions.Compression);
            Assert.Equal("Entry", Assert.Single(reloaded.Root.Entries).Title);

            await using var nullOptions = new MemoryStream();
            await KdbxFile.SaveAsync(database, nullOptions, "synthetic password".AsMemory(), options: null, cancellationToken: TestContext.Current.CancellationToken);
            nullOptions.Position = 0;
            using var nullReloaded = await KdbxFile.LoadAsync(nullOptions, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Argon2, nullReloaded.SourceWriteOptions!.Kdf);

            await using var explicitAes = new MemoryStream();
            await KdbxFile.SaveAsync(database, explicitAes, "synthetic password".AsMemory(), new KdbxWriteOptions { AesKdfRounds = 600_000 }, TestContext.Current.CancellationToken);
            explicitAes.Position = 0;
            using var overridden = await KdbxFile.LoadAsync(explicitAes, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Aes, overridden.SourceWriteOptions!.Kdf);
            Assert.Equal(600_000, overridden.SourceWriteOptions.AesKdfRounds);

            await using var explicitRounds = new MemoryStream();
            await KdbxFile.SaveAsync(database, explicitRounds, "synthetic password".AsMemory(), transformRounds: 600_000, cancellationToken: TestContext.Current.CancellationToken);
            explicitRounds.Position = 0;
            using var roundsOverride = await KdbxFile.LoadAsync(explicitRounds, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Aes, roundsOverride.SourceWriteOptions!.Kdf);
            Assert.Equal(600_000, roundsOverride.SourceWriteOptions.AesKdfRounds);
        }

        [Fact]
        public async Task Default_save_preserves_loaded_aes_rounds_and_new_database_defaults()
        {
            using var original = new KeePassDatabase();
            await using var input = new MemoryStream();
            await KdbxFile.SaveAsync(original, input, "synthetic password".AsMemory(), new KdbxWriteOptions { AesKdfRounds = 10, Compression = KdbxCompression.None }, TestContext.Current.CancellationToken);
            input.Position = 0;
            using var loaded = await KdbxFile.LoadAsync(input, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            await using var output = new MemoryStream();
            await KdbxFile.SaveAsync(loaded, output, "synthetic password".AsMemory(), cancellationToken: TestContext.Current.CancellationToken);
            output.Position = 0;
            using var reloaded = await KdbxFile.LoadAsync(output, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Aes, reloaded.SourceWriteOptions!.Kdf);
            Assert.Equal(10, reloaded.SourceWriteOptions.AesKdfRounds);
            Assert.Equal(KdbxCompression.None, reloaded.SourceWriteOptions.Compression);

            await using var newOutput = new MemoryStream();
            await KdbxFile.SaveAsync(original, newOutput, "synthetic password".AsMemory(), cancellationToken: TestContext.Current.CancellationToken);
            newOutput.Position = 0;
            using var newLoaded = await KdbxFile.LoadAsync(newOutput, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(KdbxKdf.Aes, newLoaded.SourceWriteOptions!.Kdf);
            Assert.Equal(600_000, newLoaded.SourceWriteOptions.AesKdfRounds);
        }

        [Fact]
        public void Argon2_dictionary_applies_secret_and_associated_data()
        {
            var iterations = new byte[8];
            var memory = new byte[8];
            var lanes = new byte[4];
            var version = new byte[4];
            BinaryPrimitives.WriteUInt64LittleEndian(iterations, 2);
            BinaryPrimitives.WriteUInt64LittleEndian(memory, 32 * 1024);
            BinaryPrimitives.WriteUInt32LittleEndian(lanes, 1);
            BinaryPrimitives.WriteUInt32LittleEndian(version, 0x13);
            var dictionary = new KdbxVariantDictionary
            {
                ["$UUID"] = new(0x42, Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6")),
                ["S"] = new(0x42, "12345678"u8.ToArray()),
                ["I"] = new(0x05, iterations),
                ["M"] = new(0x05, memory),
                ["P"] = new(0x04, lanes),
                ["V"] = new(0x04, version),
                ["K"] = new(0x42, "synthetic key"u8.ToArray()),
                ["A"] = new(0x42, "synthetic context"u8.ToArray()),
            };
            using var parameters = new Argon2Parameters
            {
                Variant = Argon2Variant.Argon2id,
                MemorySizeKiB = 32,
                Iterations = 2,
                DegreeOfParallelism = 1,
                TagLength = 32,
                KnownSecret = "synthetic key"u8.ToArray(),
                AssociatedData = "synthetic context"u8.ToArray(),
            };
            var expected = Argon2.DeriveKey("synthetic password"u8, "12345678"u8, parameters);
            var actual = KdbxArgon2.Derive(dictionary, "synthetic password"u8, KdbxReadOptions.Default);
            // Independently computed with RustCrypto argon2 0.6.0, version 0x13.
            Assert.Equal("1F32769B49C9FA24B57703AC68F316E1603FA989CBEF3A8639D2B4D127D6F220", Convert.ToHexString(actual));
            Assert.Equal(expected, actual);
        }

        [Fact]
        public async Task Argon2_optional_inputs_round_trip_and_are_preserved()
        {
            byte[] secret = "synthetic key"u8.ToArray();
            byte[] associated = "synthetic context"u8.ToArray();
            var options = new KdbxWriteOptions
            {
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options { MemoryKiB = 1024, Iterations = 1, Parallelism = 1 },
                SecretKey = secret,
                AssociatedData = associated,
            };
            using var original = new KeePassDatabase();
            original.AddEntry("Entry");
            await using var first = new MemoryStream();
            await KdbxFile.SaveAsync(original, first, "synthetic password".AsMemory(), options, TestContext.Current.CancellationToken);
            first.Position = 0;
            using var loaded = await KdbxFile.LoadAsync(first, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal(secret, loaded.SourceWriteOptions!.SecretKey);
            Assert.Equal(associated, loaded.SourceWriteOptions.AssociatedData);
            await using var second = new MemoryStream();
            await KdbxFile.SaveAsync(loaded, second, "synthetic password".AsMemory(), cancellationToken: TestContext.Current.CancellationToken);
            var header = KdbxOuterHeader.Read(second.ToArray(), KdbxReadOptions.Default, out _);
            var values = KdbxVariantDictionary.Read(header.KdfParameters, KdbxReadOptions.Default);
            Assert.Equal(secret, values["K"].Data);
            Assert.Equal(associated, values["A"].Data);
            second.Position = 0;
            using var reloaded = await KdbxFile.LoadAsync(second, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
            Assert.Equal("Entry", Assert.Single(reloaded.Root.Entries).Title);

            var damaged = first.ToArray();
            var index = damaged.AsSpan().IndexOf(secret);
            Assert.True(index >= 0);
            damaged[index] ^= 1;
            _ = KdbxOuterHeader.Read(damaged, KdbxReadOptions.Default, out var headerLength);
            SHA256.HashData(damaged.AsSpan(0, headerLength)).CopyTo(damaged.AsSpan(headerLength));
            await using var corrupted = new MemoryStream(damaged);
            await Assert.ThrowsAsync<CryptographicException>(() => KdbxFile.LoadAsync(corrupted, "synthetic password".AsMemory(), TestContext.Current.CancellationToken));
            var loadedOptions = loaded.SourceWriteOptions;
            loaded.Dispose();
            Assert.Null(loadedOptions.SecretKey);
            Assert.Null(loadedOptions.AssociatedData);
        }

        [Fact]
        public void Optional_inputs_are_defensively_copied_and_can_be_cleared()
        {
            byte[] secret = [1, 2, 3];
            byte[] associated = [4, 5, 6];
            var options = new KdbxWriteOptions { SecretKey = secret, AssociatedData = associated };
            secret[0] = 9;
            associated[0] = 9;
            var secretCopy = options.SecretKey!;
            var associatedCopy = options.AssociatedData!;
            secretCopy[1] = 9;
            associatedCopy[1] = 9;
            Assert.Equal(new byte[] { 1, 2, 3 }, options.SecretKey);
            Assert.Equal(new byte[] { 4, 5, 6 }, options.AssociatedData);
            options.SecretKey = null;
            options.AssociatedData = null;
            Assert.Null(options.SecretKey);
            Assert.Null(options.AssociatedData);
        }

        [Theory]
        [InlineData("success")]
        [InlineData("hmac")]
        [InlineData("truncated")]
        [InlineData("outer")]
        public async Task Header_buffers_are_cleared_after_load(string scenario)
        {
            var options = new KdbxWriteOptions
            {
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options { MemoryKiB = 1024, Iterations = 1, Parallelism = 1 },
                SecretKey = "synthetic key"u8.ToArray(),
                AssociatedData = "synthetic context"u8.ToArray(),
            };
            using var database = new KeePassDatabase();
            await using var file = new MemoryStream();
            await KdbxFile.SaveAsync(database, file, "synthetic password".AsMemory(), options, TestContext.Current.CancellationToken);
            var bytes = file.ToArray();
            var header = KdbxOuterHeader.Read(bytes, KdbxReadOptions.Default, out var headerLength);
            if (scenario == "hmac")
                bytes[headerLength + 32] ^= 1;
            if (scenario == "truncated")
            {
                var location = bytes.AsSpan(0, headerLength).IndexOf("synthetic key"u8);
                Assert.True(location >= 0);
                bytes = bytes[..(location + 3)];
            }

            var buffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(buffers.Add))
            await using (var input = new MemoryStream(bytes))
            {
                if (scenario == "outer")
                {
                    Assert.Throws<KdbxFormatException>(() => KdbxOuterHeader.Read(bytes.AsSpan(0, headerLength - 2), KdbxReadOptions.Default, out _));
                }
                else if (scenario == "success")
                {
                    using var loaded = await KdbxFile.LoadAsync(input, "synthetic password".AsMemory(), TestContext.Current.CancellationToken);
                    Assert.NotNull(loaded.Root);
                }
                else
                {
                    var failure = await Record.ExceptionAsync(() => KdbxFile.LoadAsync(input, "synthetic password".AsMemory(), TestContext.Current.CancellationToken));
                    Assert.True(failure is KdbxFormatException or CryptographicException);
                }
            }

            Assert.NotEmpty(buffers);
            Assert.All(buffers, static buffer => Assert.True(buffer.All(static value => value == 0), "A tracked buffer was not cleared."));
            Assert.NotEmpty(header.KdfParameters);
        }

        [Fact]
        public void Dictionary_failure_clears_allocated_secret_values()
        {
            var dictionary = new KdbxVariantDictionary { ["K"] = new(0x42, "synthetic key"u8.ToArray()) };
            var encoded = dictionary.Write();
            var buffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(buffers.Add))
                Assert.Throws<KdbxFormatException>(() => KdbxVariantDictionary.Read(encoded.AsSpan(0, encoded.Length - 1), KdbxReadOptions.Default));
            Assert.NotEmpty(buffers);
            Assert.All(buffers, static buffer => Assert.True(buffer.All(static value => value == 0), "A dictionary buffer was not cleared."));
        }
    }
}
