namespace Neotales.Crypto.Tests
{

    public class ScryptTests
    {
        [Theory]
        [InlineData(
            "",
            "",
            16,
            1,
            1,
            "77D6576238657B203B19CA42C18A0497F16B4844E3074AE8DFDFFA3FEDE21442"
                + "FCD0069DED0948F8326A753A0FC81F17E8D3E0FB2E0D3628CF35E20C38D18906")]
        [InlineData(
            "password",
            "NaCl",
            1024,
            8,
            16,
            "FDBABE1C9D3472007856E7190D01E9FE7C6AD7CBC8237830E77376634B373162"
                + "2EAF30D92E22A3886FF109279D9830DAC727AFB94A83EE6D8360CBDFA2CC0640")]
        [InlineData(
            "pleaseletmein",
            "SodiumChloride",
            16384,
            8,
            1,
            "7023BDCB3AFD7348461C06CD81FD38EBFDA8FBBA904F8E3EA9B543F6545DA1F2"
                + "D5432955613F0FCF62D49705242A9AF9E61E85DC0D651E40DFCF017B45575887")]
        public void DeriveKey_Matches_Rfc7914_Vectors(string secret, string salt, int cost, int blockSize, int parallelization, string expectedHex)
        {
            var parameters = new ScryptParameters
            {
                Cost = cost,
                BlockSize = blockSize,
                Parallelization = parallelization,
            };

            var key = Scrypt.DeriveKey(
                System.Text.Encoding.ASCII.GetBytes(secret),
                System.Text.Encoding.ASCII.GetBytes(salt),
                64,
                parameters,
                TestContext.Current.CancellationToken);

            var actualHex = Convert.ToHexString(key);

            Assert.Equal(expectedHex, actualHex);
        }

        [Fact]
        public void DeriveKey_Writes_To_The_Common_Key_Deriver_Contract()
        {
            IKeyDeriver deriver = new ScryptKeyDeriver(new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
            });
            Span<byte> destination = stackalloc byte[32];

            deriver.DeriveKey("password"u8, "salt"u8, destination, TestContext.Current.CancellationToken);

            Assert.Equal(KeyDerivationAlgorithm.Scrypt, deriver.Algorithm);
            Assert.NotEqual(new byte[32], destination.ToArray());
        }

        [Theory]
        [InlineData(1)]
        [InlineData(31)]
        [InlineData(33)]
        [InlineData(65)]
        public void DeriveKey_Supports_Non_Block_Aligned_Output(int outputLength)
        {
            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
            };
            var fullKey = Scrypt.DeriveKey("password"u8, "salt"u8, 65, parameters, TestContext.Current.CancellationToken);
            var partialKey = Scrypt.DeriveKey("password"u8, "salt"u8, outputLength, parameters, TestContext.Current.CancellationToken);

            Assert.Equal(fullKey.AsSpan(0, outputLength).ToArray(), partialKey);
        }

        [Fact]
        public void KeyDeriver_Copies_Its_Parameters()
        {
            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
            };
            var deriver = new ScryptKeyDeriver(parameters);
            parameters.Cost = 1;
            Span<byte> destination = stackalloc byte[32];

            deriver.DeriveKey("password"u8, "salt"u8, destination, TestContext.Current.CancellationToken);

            Assert.NotEqual(new byte[32], destination.ToArray());
        }

        [Theory]
        [InlineData(1)]
        [InlineData(3)]
        public void DeriveKey_Rejects_Invalid_Cost(int cost)
        {
            var parameters = new ScryptParameters
            {
                Cost = cost,
                BlockSize = 1,
                Parallelization = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("password"u8, "salt"u8, 32, parameters, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Rejects_A_Cost_Outside_The_Rfc_Range()
        {
            var parameters = new ScryptParameters
            {
                Cost = 1 << 16,
                BlockSize = 1,
                Parallelization = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("password"u8, "salt"u8, 32, parameters, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Rejects_A_Work_Buffer_Over_Its_Configured_Limit()
        {
            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
                MaximumMemoryBytes = 1,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("password"u8, "salt"u8, 32, parameters, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Observes_Cancellation_Before_Allocating_Work_Buffers()
        {
            var cancellationSource = new CancellationTokenSource();
            cancellationSource.Cancel();
            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
            };

            Assert.Throws<OperationCanceledException>(() => Scrypt.DeriveKey("password"u8, "salt"u8, 32, parameters, cancellationSource.Token));
        }

        [Fact]
        public void DeriveKey_Rejects_Input_Above_Its_Configured_Limit()
        {
            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
                MaximumInputBytes = 4,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("password"u8, "salt"u8, 32, parameters, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Rejects_Output_Above_Its_Configured_Limit()
        {
            var parameters = new ScryptParameters
            {
                Cost = 2,
                BlockSize = 1,
                Parallelization = 1,
                MaximumOutputBytes = 4,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("pass"u8, "salt"u8, 5, parameters, TestContext.Current.CancellationToken));
        }

        [Fact]
        public void DeriveKey_Rejects_Invalid_Parameters_Before_Allocating_Output()
        {
            var parameters = new ScryptParameters
            {
                Cost = 1,
                MaximumOutputBytes = int.MaxValue,
            };

            Assert.Throws<ArgumentOutOfRangeException>(() => Scrypt.DeriveKey("pass"u8, "salt"u8, int.MaxValue, parameters, TestContext.Current.CancellationToken));
        }
    }

}
