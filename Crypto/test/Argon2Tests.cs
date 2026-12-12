namespace Neotales.Crypto.Tests
{

    public class Argon2Tests
    {
        [Fact]
        public void Argon2id_wrapper_uses_iv_and_secret()
        {
            // RustCrypto argon2 0.6.0, Argon2id v19, 32 KiB, 2 passes, 1 lane;
            // combined secret = known secret || IV, associated data = "context".
            using var wrapper = new Argon2Parameters
            {
                Iterations = 2,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
                TagLength = 32,
                KnownSecret = "secret-a"u8.ToArray(),
                AssociatedData = "context"u8.ToArray(),
            };
            using var direct = new Argon2Parameters
            {
                Variant = Argon2Variant.Argon2id,
                Iterations = 2,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
                TagLength = 32,
                KnownSecret = "secret-aiv-a"u8.ToArray(),
                AssociatedData = "context"u8.ToArray(),
            };
            var first = Argon2Id.DeriveKey("example"u8, "12345678"u8, "iv-a"u8, wrapper);
            Assert.Equal("3B3B8B2E3E58CFBE5BF0BB19D29DBC48DFCCD1A195F0DD8169F795D3F4F0848B", Convert.ToHexString(first));
            Assert.Equal(Argon2.DeriveKey("example"u8, "12345678"u8, direct), first);
            Assert.Equal("0F35AF03F9A5FB726732B182981CBAFA6E2B8C52CDB11FACDB70E461B0C53E95", Convert.ToHexString(Argon2Id.DeriveKey("example"u8, "12345678"u8, "iv-b"u8, wrapper)));
            wrapper.KnownSecret = "secret-b"u8.ToArray();
            Assert.Equal("CA90312B68699AB8716B05EFB5802231469E2F1A33A80367F004458EC2A9A819", Convert.ToHexString(Argon2Id.DeriveKey("example"u8, "12345678"u8, "iv-a"u8, wrapper)));
        }

        // Independently computed with RustCrypto argon2 0.6.0, version 0x13:
        // password "test-input", salt "test-salt-16byte", 3 passes, 1 lane,
        // and a 32-byte output. The 508/516 KiB cases straddle the 128-block
        // address boundary; 8192 KiB exercises the KeePass fixture settings.
        [Theory]
        [InlineData(Argon2Variant.Argon2i, 508, "2E94219F9B92CD4E7FB9403710889307DC914368DF5C6AE2DD6A231C71E03086")]
        [InlineData(Argon2Variant.Argon2i, 516, "BC9BABA88B6E5DA71C5C03D740785B2B1E16AC3295F2FCD0AB54D750034A8C0D")]
        [InlineData(Argon2Variant.Argon2i, 8192, "ED116B3505CE405F591C2583A44E7BFAFB4D11460BA903A14C66A1CC93408F3B")]
        [InlineData(Argon2Variant.Argon2id, 508, "FC26916B7263E9EB4C7A57C8B9DEFF707BF48C6461BDF7318FCB039284A2BA3F")]
        [InlineData(Argon2Variant.Argon2id, 516, "8CAA411545ACEEEEB7C66FCFA7592E16EE1C38928AAA90C7B71D60B87CE6D7D6")]
        [InlineData(Argon2Variant.Argon2id, 8192, "55A361CB3036B25EEAE9E2475A5557681C0FECB750201BFF913663F3322B5246")]
        [InlineData(Argon2Variant.Argon2d, 8192, "6FB145D1ED104C504E6C4775197EB460D01B6A79B8E4238431E871A111F5ECF9")]
        public void Data_independent_addressing_matches_rustcrypto_across_address_block_boundary(Argon2Variant variant, int memory, string expected)
        {
            var parameters = new Argon2Parameters
            {
                Variant = variant,
                Iterations = 3,
                MemorySizeKiB = memory,
                DegreeOfParallelism = 1,
                TagLength = 32,
            };
            Assert.Equal(expected, Convert.ToHexString(Argon2.DeriveKey("test-input"u8, "test-salt-16byte"u8, parameters)));
        }

        [Fact]
        public void Parameters_Dispose_Clears_Retained_Secret_Values()
        {
            var parameters = new Argon2Parameters
            {
                AssociatedData = "context"u8.ToArray(),
                KnownSecret = "pepper"u8.ToArray(),
            };

            parameters.Dispose();

            Assert.Empty(parameters.AssociatedData);
            Assert.Empty(parameters.KnownSecret);
        }

        [Theory]
        [InlineData(Argon2Variant.Argon2d, "512B391B6F1162975371D30919734294F868E3BE3984F3C1A13A4DB9FABE4ACB")]
        [InlineData(Argon2Variant.Argon2i, "C814D9D1DC7F37AA13F0D77F2494BDA1C8DE6B016DD388D29952A4C4672B6CE8")]
        [InlineData(Argon2Variant.Argon2id, "0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659")]
        public void DeriveKey_Matches_Rfc9106_Test_Vector(Argon2Variant variant, string expectedHex)
        {
            var parameters = new Argon2Parameters
            {
                Variant = variant,
                Iterations = 3,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 4,
                TagLength = 32,
                AssociatedData = [.. Enumerable.Repeat((byte)0x04, 12)],
                KnownSecret = [.. Enumerable.Repeat((byte)0x03, 8)],
            };

            var password = Enumerable.Repeat((byte)0x01, 32).ToArray();
            var salt = Enumerable.Repeat((byte)0x02, 16).ToArray();
            var key = Argon2.DeriveKey(password, salt, parameters);

            Assert.Equal(expectedHex, Convert.ToHexString(key));
        }

        [Fact]
        public void DeriveKey_Changes_When_AssociatedData_Changes()
        {
            var first = new Argon2Parameters
            {
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
                Iterations = 2,
                TagLength = 16,
                AssociatedData = "first"u8.ToArray(),
            };
            var second = new Argon2Parameters
            {
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
                Iterations = 2,
                TagLength = 16,
                AssociatedData = "second"u8.ToArray(),
            };

            var password = "dummy-password"u8.ToArray();
            var salt = "1234567890123456"u8.ToArray();

            Assert.NotEqual(Argon2.DeriveKey(password, salt, first), Argon2.DeriveKey(password, salt, second));
        }

        [Fact]
        public void Parameters_Copy_Associated_Data_And_Known_Secret()
        {
            var associatedData = "context"u8.ToArray();
            var knownSecret = "pepper"u8.ToArray();
            var parameters = new Argon2Parameters
            {
                AssociatedData = associatedData,
                KnownSecret = knownSecret,
            };
            associatedData[0] = 0;
            knownSecret[0] = 0;

            Assert.Equal("context"u8.ToArray(), parameters.AssociatedData);
            Assert.Equal("pepper"u8.ToArray(), parameters.KnownSecret);
        }

        [Fact]
        public void Argon2Id_Uses_Parameter_Copies_Without_Mutating_Source_Secrets()
        {
            using var parameters = new Argon2Parameters
            {
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
                Iterations = 2,
                TagLength = 16,
                AssociatedData = "context"u8.ToArray(),
                KnownSecret = "pepper"u8.ToArray(),
            };

            var result = Argon2Id.DeriveKey("password"u8, "1234567890123456"u8, "iv"u8, parameters);

            Assert.Equal(16, result.Length);
            Assert.Equal("context"u8.ToArray(), parameters.AssociatedData);
            Assert.Equal("pepper"u8.ToArray(), parameters.KnownSecret);
        }

        [Fact]
        public void DeriveKey_Rejects_Too_Little_Memory()
        {
            var parameters = new Argon2Parameters
            {
                MemorySizeKiB = 7,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("password"u8, "salt"u8, parameters));
        }

        [Fact]
        public void DeriveKey_Rejects_Memory_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                MemorySizeKiB = 32,
                MaximumMemorySizeKiB = 31,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("password"u8, "salt"u8, parameters));
        }

        [Fact]
        public void DeriveKey_Rejects_Iterations_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                Iterations = 2,
                MaximumIterations = 1,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("password"u8, "salt"u8, parameters));
        }

        [Fact]
        public void DeriveKey_Rejects_A_Tag_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                TagLength = 16,
                MaximumTagLength = 15,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("password"u8, "salt"u8, parameters));
        }

        [Fact]
        public void DeriveKey_Rejects_Input_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                MaximumInputBytes = 4,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("password"u8, "salt"u8, parameters));
        }

        [Fact]
        public void DeriveKey_Rejects_KnownSecret_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                KnownSecret = "secret"u8.ToArray(),
                MaximumInputBytes = 4,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2.DeriveKey("pass"u8, "salt"u8, parameters));
        }

        [Fact]
        public void Argon2Id_Rejects_Iv_And_KnownSecret_Above_Its_Configured_Limit()
        {
            var parameters = new Argon2Parameters
            {
                KnownSecret = "key"u8.ToArray(),
                MaximumInputBytes = 4,
                MemorySizeKiB = 32,
                DegreeOfParallelism = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Argon2Id.DeriveKey("pass"u8, "salt"u8, "iv"u8, parameters));
        }
    }

}
