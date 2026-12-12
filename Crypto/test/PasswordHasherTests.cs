using System.Buffers.Binary;
using System.Text;

namespace Neotales.Crypto.Tests
{

    public class PasswordHasherTests
    {
        [Fact]
        public void Legacy_pre_fix_fixture_is_verified_and_needs_rehash()
        {
            var hash = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "argon2-legacy", "legacy-hash.txt"));
            var hasher = new PasswordHasher();
            Assert.Equal(PasswordHashResult.NeedsRehash, hasher.Verify("dn-crypto parity test", hash));
            Assert.Equal(PasswordHashResult.Failed, hasher.Verify("wrong", hash));
        }

        [Theory]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public void Each_legacy_variant_verifies_only_the_correct_password(bool legacyAddress, bool legacyWrapper)
        {
            using var parameters = new Argon2Parameters { Iterations = 1, MemorySizeKiB = 516, DegreeOfParallelism = 1, TagLength = 32 };
            var hasher = new PasswordHasher(new PasswordHasherOptions { Argon2Parameters = parameters });
            var bytes = Convert.FromBase64String(hasher.Hash("synthetic password"));
            var saltLength = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(20));
            var ivLength = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(24));
            var salt = bytes.AsSpan(32, saltLength).ToArray();
            var iv = bytes.AsSpan(32 + saltLength, ivLength).ToArray();
            var derived = Argon2Id.DeriveLegacyKey("synthetic password"u8, salt, iv, parameters, legacyAddress, legacyWrapper);
            derived.CopyTo(bytes.AsSpan(32 + saltLength + ivLength));
            var hash = Convert.ToBase64String(bytes);
            Assert.Equal(PasswordHashResult.NeedsRehash, hasher.Verify("synthetic password", hash));
            Assert.Equal(PasswordHashResult.Failed, hasher.Verify("wrong", hash));
        }

        [Fact]
        public void Empty_password_is_not_accepted()
        {
            var hasher = new PasswordHasher();
            Assert.ThrowsAny<ArgumentException>(() => hasher.Hash(string.Empty));
            Assert.Equal(PasswordHashResult.Failed, hasher.Verify(string.Empty, "invalid"));
            Assert.Equal(PasswordHashResult.Failed, hasher.Verify((string)null!, "invalid"));
            Assert.Equal(PasswordHashResult.Failed, hasher.Verify(ReadOnlySpan<byte>.Empty, Encoding.UTF8.GetBytes("invalid")));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Unsupported_argon2_secret_or_associated_data_is_rejected(bool secret)
        {
            using var parameters = new Argon2Parameters();
            if (secret)
                parameters.KnownSecret = "synthetic"u8.ToArray();
            else
                parameters.AssociatedData = "synthetic"u8.ToArray();
            var error = Assert.Throws<ArgumentException>(() => new PasswordHasher(new PasswordHasherOptions { Argon2Parameters = parameters }));
            Assert.Contains(secret ? "KnownSecret" : "AssociatedData", error.Message);
        }

        [Fact]
        public void HashAndVerify_Argon2Id_ReturnsSuccess()
        {
            var options = new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Argon2Id,
                SaltLength = 12,
                IvLength = 12,
                HashLength = 16,
                Argon2Parameters = new Argon2Parameters
                {
                    Iterations = 1,
                    MemorySizeKiB = 32,
                    DegreeOfParallelism = 1,
                    TagLength = 16,
                },
            };

            var hasher = new PasswordHasher(options);
            var hash = hasher.Hash("correct horse battery staple");

            Assert.Equal(PasswordHashResult.Success, hasher.Verify("correct horse battery staple", hash));
        }

        [Fact]
        public void HashAndVerify_Pbkdf2_ReturnsSuccess()
        {
            var options = new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Pbkdf2,
                SaltLength = 12,
                IvLength = 12,
                HashLength = 32,
                Pbkdf2Iterations = 500,
                Pbkdf2HashAlgorithm = PasswordPbkdf2Algorithm.SHA512,
            };

            var hasher = new PasswordHasher(options);
            var hash = hasher.Hash("correct horse battery staple");

            Assert.Equal(PasswordHashResult.Success, hasher.Verify("correct horse battery staple", hash));
        }

        [Fact]
        public void Verify_WithWrongPassword_ReturnsFailed()
        {
            var options = new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Pbkdf2,
                Pbkdf2Iterations = 500,
            };

            var hasher = new PasswordHasher(options);
            var hash = hasher.Hash("first password");

            Assert.Equal(PasswordHashResult.Failed, hasher.Verify("wrong password", hash));
        }

        [Fact]
        public void Verify_WithOlderArgon2Policy_ReturnsNeedsRehash()
        {
            var oldHasher = new PasswordHasher(new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Argon2Id,
                SaltLength = 12,
                IvLength = 12,
                HashLength = 16,
                Argon2Parameters = new Argon2Parameters
                {
                    Iterations = 1,
                    MemorySizeKiB = 32,
                    DegreeOfParallelism = 1,
                    TagLength = 16,
                },
            });

            var legacyHash = oldHasher.Hash("upgrade me");

            var currentHasher = new PasswordHasher(new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Argon2Id,
                SaltLength = 12,
                IvLength = 12,
                HashLength = 16,
                Argon2Parameters = new Argon2Parameters
                {
                    Iterations = 2,
                    MemorySizeKiB = 32,
                    DegreeOfParallelism = 1,
                    TagLength = 16,
                },
            });

            Assert.Equal(PasswordHashResult.NeedsRehash, currentHasher.Verify("upgrade me", legacyHash));
        }

        [Fact]
        public void Verify_Pbkdf2HashWithArgon2Default_ReturnsNeedsRehash()
        {
            var pbkdf2Hasher = new PasswordHasher(new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Pbkdf2,
                SaltLength = 12,
                IvLength = 12,
                HashLength = 32,
                Pbkdf2Iterations = 500,
            });

            var legacyHash = pbkdf2Hasher.Hash("migrate me");
            var defaultHasher = new PasswordHasher();

            Assert.Equal(PasswordHashResult.NeedsRehash, defaultHasher.Verify("migrate me", legacyHash));
        }

        [Fact]
        public void Verify_Rejects_Untrusted_Pbkdf2_Cost()
        {
            var hasher = new PasswordHasher(new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Pbkdf2,
                Pbkdf2Iterations = 2_000,
            });
            var hash = hasher.Hash("costly");
            var limited = new PasswordHasher(new PasswordHasherOptions
            {
                PreferredAlgorithm = PasswordHashAlgorithm.Pbkdf2,
                Pbkdf2Iterations = 2_000,
                MaximumVerifyIterations = 100,
            });

            Assert.Equal(PasswordHashResult.Failed, limited.Verify("costly", hash));
        }
    }
}
