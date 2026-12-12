namespace Neotales.Crypto.Tests
{

    public class Argon2Tests
    {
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
