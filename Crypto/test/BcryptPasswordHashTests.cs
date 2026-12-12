using System.Text;

namespace Neotales.Crypto.Tests
{

    public class BcryptPasswordHashTests
    {
        [Fact]
        public void Verify_Matches_Apache_Htpasswd_Bcrypt_Output()
        {
            const string hash = "$2y$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W";

            Assert.True(BcryptPasswordHash.Verify("password"u8, hash));
            Assert.False(BcryptPasswordHash.Verify("wrong password"u8, hash));
            Assert.Equal(4, BcryptPasswordHash.GetCost(hash));
            Assert.True(BcryptPasswordHash.NeedsRehash(hash, 5));
            Assert.True(BcryptPasswordHash.Verify("password"u8, hash, maximumCost: 4));
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                BcryptPasswordHash.Verify("password"u8, hash, maximumCost: 3));
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                BcryptPasswordHash.Verify("password"u8, hash, maximumCost: 17));
        }

        [Fact]
        public void Verify_Matches_JBcrypt_Empty_Password_Vector()
        {
            const string hash = "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.";

            Assert.True(BcryptPasswordHash.Verify(""u8, hash));
            Assert.False(BcryptPasswordHash.Verify("password"u8, hash));
        }

        [Fact]
        public void Verify_Matches_Go_Bcrypt_Output()
        {
            // https://github.com/golang/crypto/blob/master/bcrypt/bcrypt_test.go
            const string hash = "$2a$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga";

            Assert.True(BcryptPasswordHash.Verify("allmine"u8, hash));
            Assert.False(BcryptPasswordHash.Verify("not-allmine"u8, hash));
            Assert.Equal(10, BcryptPasswordHash.GetCost(hash));
        }

        [Fact]
        public void Hash_Matches_Go_Bcrypt_Vector()
        {
            // Same salt and digest as the Go bcrypt test vector above.
            var salt = new byte[]
            {
                101, 201, 101, 75, 19, 227, 199, 20,
                239, 236, 133, 32, 30, 109, 243, 30,
            };

            var hash = BcryptPasswordHash.Hash("allmine"u8, salt, cost: 10);

            Assert.Equal("$2b$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga", hash);
        }

        [Fact]
        public void Hash_Produces_A_Verifiable_Bcrypt_Modular_Crypt_String()
        {
            var hash = BcryptPasswordHash.Hash("password"u8, cost: 4);

            Assert.StartsWith("$2b$04$", hash, StringComparison.Ordinal);
            Assert.True(BcryptPasswordHash.Verify("password"u8, hash));
            Assert.False(BcryptPasswordHash.Verify("wrong password"u8, hash));
        }

        [Fact]
        public void Hash_Rejects_Passwords_Longer_Than_72_Bytes()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                BcryptPasswordHash.Hash(new byte[BcryptPasswordHash.MaxPasswordSizeInBytes + 1]));
        }

        [Fact]
        public void Verify_Rejects_Passwords_Longer_Than_72_Bytes()
        {
            const string hash = "$2y$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W";

            Assert.False(BcryptPasswordHash.Verify(new byte[BcryptPasswordHash.MaxPasswordSizeInBytes + 1], hash));
        }

        [Theory]
        [InlineData("")]
        [InlineData("$2x$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W")]
        [InlineData("$2b$03$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W")]
        [InlineData("$2b$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/!")]
        [InlineData("$2b$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/")]
        public void Verify_Rejects_Malformed_Modular_Crypt_Strings(string hash)
        {
            Assert.False(BcryptPasswordHash.Verify("password"u8, hash));
        }

        [Fact]
        public void Verify_Rejects_Non_Ascii_Bcrypt_Base64()
        {
            const string valid = "$2y$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W";
            var nonAscii = valid.Replace('/', '\u012f');

            Assert.False(BcryptPasswordHash.Verify("password"u8, nonAscii));
            Assert.Throws<FormatException>(() => BcryptPasswordHash.GetCost(nonAscii));
        }

        [Fact]
        public void Hash_And_Verify_Are_Concurrent()
        {
            var hashes = new string[8];

            Parallel.For(
                0,
                hashes.Length,
                index =>
            {
                hashes[index] = BcryptPasswordHash.Hash(Encoding.UTF8.GetBytes($"password-{index}"), cost: 4);
            });

            Parallel.For(
                0,
                hashes.Length,
                index =>
            {
                Assert.True(BcryptPasswordHash.Verify(Encoding.UTF8.GetBytes($"password-{index}"), hashes[index]));
            });
        }

        [Fact]
        public void Hash_And_Verify_Allocate_A_Bounded_Amount_Per_Operation()
        {
            var salt = new byte[]
            {
                101, 201, 101, 75, 19, 227, 199, 20,
                239, 236, 133, 32, 30, 109, 243, 30,
            };

            const string expected = "$2b$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga";

            _ = BcryptPasswordHash.Hash("warmup"u8, salt, cost: 4);
            _ = BcryptPasswordHash.Verify("allmine"u8, expected);

            var beforeHash = GC.GetAllocatedBytesForCurrentThread();
            var hash = BcryptPasswordHash.Hash("password"u8, salt, cost: 4);
            var hashAllocation = GC.GetAllocatedBytesForCurrentThread() - beforeHash;

            var beforeVerify = GC.GetAllocatedBytesForCurrentThread();
            var valid = BcryptPasswordHash.Verify("allmine"u8, expected);
            var verifyAllocation = GC.GetAllocatedBytesForCurrentThread() - beforeVerify;

            Assert.True(hashAllocation <= 64 * 1024, $"bcrypt hash allocated {hashAllocation} bytes.");
            Assert.True(verifyAllocation <= 64 * 1024, $"bcrypt verify allocated {verifyAllocation} bytes.");
            Assert.True(valid);
            GC.KeepAlive(hash);
        }

        [Fact]
        public void Verify_Rejects_Mutated_Modular_Crypt_Corpus_Without_Throwing()
        {
            const string valid = "$2y$04$10NU4r76Q4nBoXH7Sw4RKu9LjsXUslmRavZFzvlPUCYI3Hkl4xX/W";
            var random = new Random(20260920);

            for (var index = 0; index < 128; index++)
            {
                var mutated = valid.ToCharArray();
                var position = random.Next(7, mutated.Length);
                var replacement = (char)random.Next(33, 127);
                if (replacement == mutated[position])
                {
                    replacement = replacement == '~' ? '!' : (char)(replacement + 1);
                }

                mutated[position] = replacement;

                Assert.False(BcryptPasswordHash.Verify("password"u8, mutated));
            }
        }
    }

}
