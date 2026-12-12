namespace Neotales.Crypto.Tests
{

    public class OpenSshBcryptPbkdfTests
    {
        [Fact]
        public void DeriveKey_Matches_OpenBsd_BcryptPbkdf_Vector()
        {
            var derived = OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, rounds: 4, outputLength: 32, TestContext.Current.CancellationToken);

            Assert.Equal(
                Convert.FromHexString(
                    "5BBF0CC293587F1C3635555C27796598D47E579071BF427E9D8FBE842ABA34D9"),
                derived);
        }

        [Fact]
        public void DeriveKey_Expands_To_Multiple_Blocks_Deterministically()
        {
            var first = OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, rounds: 4, outputLength: 32, TestContext.Current.CancellationToken);
            var expanded = OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, rounds: 4, outputLength: 64, TestContext.Current.CancellationToken);

            Assert.Equal(64, expanded.Length);
            Assert.NotEqual(first, expanded.AsSpan(0, 32).ToArray());
            Assert.NotEqual(expanded.AsSpan(0, 32).ToArray(), expanded.AsSpan(32, 32).ToArray());
        }

        [Fact]
        public void DeriveKey_Is_Deterministic_And_Implements_The_Common_Contract()
        {
            IKeyDeriver deriver = new OpenSshBcryptPbkdfKeyDeriver(rounds: 1);
            Span<byte> first = stackalloc byte[32];
            Span<byte> second = stackalloc byte[32];

            deriver.DeriveKey("password"u8, "salt"u8, first, TestContext.Current.CancellationToken);
            deriver.DeriveKey("password"u8, "salt"u8, second, TestContext.Current.CancellationToken);

            Assert.Equal(KeyDerivationAlgorithm.OpenSshBcryptPbkdf, deriver.Algorithm);
            Assert.Equal(first.ToArray(), second.ToArray());
            Assert.NotEqual(new byte[32], first.ToArray());
        }

        [Fact]
        public void DeriveKey_Observes_Cancellation_Before_Work_Begins()
        {
            using var cancellationSource = new CancellationTokenSource();
            cancellationSource.Cancel();

            Assert.Throws<OperationCanceledException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, 1, 32, cancellationSource.Token));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData((1 << 20) + 1)]
        public void DeriveKey_Rejects_Invalid_Rounds(int rounds)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, rounds, 32, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void KeyDeriver_Rejects_An_Invalid_Round_Count_At_Construction()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                _ = new OpenSshBcryptPbkdfKeyDeriver(OpenSshBcryptPbkdf.MaximumRounds + 1));
        }

        [Fact]
        public void DeriveKey_Rejects_An_Oversized_Password_Before_Work_Begins()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey(new byte[(1 << 20) + 1], "salt"u8, 1, 32, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Rejects_Invalid_Salt_And_Output_Lengths_Before_Work_Begins()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, [], 1, 32, TestContext.Current.CancellationToken));
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, new byte[(1 << 20) + 1], 1, 32, TestContext.Current.CancellationToken));
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, 1, 0, TestContext.Current.CancellationToken));
            Assert.Throws<ArgumentOutOfRangeException>(() => OpenSshBcryptPbkdf.DeriveKey("password"u8, "salt"u8, 1, 1025, TestContext.Current.CancellationToken));
        }
    }

}
