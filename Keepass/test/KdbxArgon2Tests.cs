using Neotales.Crypto;

namespace Neotales.KeePass.Tests
{

    public class KdbxArgon2Tests
    {
        [Fact]
        public void Kdbx_argon2id_matches_the_local_crypto_implementation()
        {
            var password = "example-password"u8;
            var salt = "1234567890123456"u8;
            var options = new KdbxReadOptions { MaxKdfRounds = 2, MaxDecompressedBytes = 16 * 1024 * 1024 };

            var actual = KdbxArgon2.Derive(true, password, salt, 2, 8192, 1, options);
            var expected = Argon2.DeriveKey(
                password,
                salt,
                new Argon2Parameters
                {
                    Variant = Argon2Variant.Argon2id,
                    Iterations = 2,
                    MemorySizeKiB = 8192,
                    DegreeOfParallelism = 1,
                    TagLength = 32,
                });

            Assert.Equal(expected, actual);
        }

        [Fact]
        public void Kdbx_argon2_rejects_excessive_parameters()
        {
            var options = new KdbxReadOptions { MaxArgon2Iterations = 1 };

            Assert.Throws<KdbxFormatException>(
                () => KdbxArgon2.Derive(true, "password"u8, "1234567890123456"u8, 2, 8, 1, options));
        }

        [Fact]
        public void Kdbx_argon2_honors_a_valid_custom_iteration_limit()
        {
            var options = new KdbxReadOptions
            {
                MaxKdfRounds = 11,
                MaxDecompressedBytes = 32 * 1024,
            };

            var actual = KdbxArgon2.Derive(true, "password"u8, "1234567890123456"u8, 11, 32, 1, options);

            Assert.Equal(32, actual.Length);
        }

        [Fact]
        public void Kdbx_argon2_rejects_memory_below_the_lane_minimum()
        {
            var options = new KdbxReadOptions();

            var exception = Assert.Throws<KdbxFormatException>(() => KdbxArgon2.Derive(true, "password"u8, "1234567890123456"u8, 1, 8, 2, options));

            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }
    }
}
