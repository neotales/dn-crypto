using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class Sntrup761Tests
    {
        [Fact]
        public void Matches_Nist_Known_Answer()
        {
            Assert.Skip("The NIST known-answer file is held until the vector is cleared.");

            var vector = ReadVector("sntrup761-count0.txt");
            var random = new NistAesCtrDrbg(Convert.FromHexString(vector["seed"]));
            var publicKey = new byte[Sntrup761.PublicKeySizeInBytes];
            var secretKey = new byte[Sntrup761.SecretKeySizeInBytes];
            var ciphertext = new byte[Sntrup761.CiphertextSizeInBytes];
            var sharedSecret = new byte[Sntrup761.SharedSecretSizeInBytes];
            Sntrup761.GenerateKeyPair(publicKey, secretKey, random.Fill);
            Sntrup761.Encapsulate(publicKey, ciphertext, sharedSecret, random.Fill);
            Sntrup761.Decapsulate(ciphertext, secretKey, sharedSecret);

            Assert.Equal(vector["sk"], Convert.ToHexString(secretKey));
            Assert.Equal(vector["pk"], Convert.ToHexString(publicKey));
            Assert.Equal(vector["ct"], Convert.ToHexString(ciphertext));
            Assert.Equal(vector["ss"], Convert.ToHexString(sharedSecret));
        }

        [Fact]
        public void Decapsulation_Rejects_A_Tampered_Ciphertext()
        {
            var publicKey = new byte[Sntrup761.PublicKeySizeInBytes];
            var secretKey = new byte[Sntrup761.SecretKeySizeInBytes];
            var ciphertext = new byte[Sntrup761.CiphertextSizeInBytes];
            var expected = new byte[Sntrup761.SharedSecretSizeInBytes];
            var actual = new byte[Sntrup761.SharedSecretSizeInBytes];
            Sntrup761.GenerateKeyPair(publicKey, secretKey);
            Sntrup761.Encapsulate(publicKey, ciphertext, expected);
            ciphertext[0] ^= 1;
            Sntrup761.Decapsulate(ciphertext, secretKey, actual);

            Assert.NotEqual(expected, actual);
        }

        [Fact]
        public void Rejects_Invalid_Buffer_Lengths()
        {
            Assert.Throws<ArgumentException>(() => Sntrup761.GenerateKeyPair(
                new byte[Sntrup761.PublicKeySizeInBytes - 1],
                new byte[Sntrup761.SecretKeySizeInBytes]));
            Assert.Throws<ArgumentException>(() => Sntrup761.Encapsulate(
                new byte[Sntrup761.PublicKeySizeInBytes],
                new byte[Sntrup761.CiphertextSizeInBytes],
                new byte[Sntrup761.SharedSecretSizeInBytes - 1]));
            Assert.Throws<ArgumentException>(() => Sntrup761.Decapsulate(
                new byte[Sntrup761.CiphertextSizeInBytes],
                new byte[Sntrup761.SecretKeySizeInBytes - 1],
                new byte[Sntrup761.SharedSecretSizeInBytes]));
        }

        private static Dictionary<string, string> ReadVector(string name)
        {
            var path = Path.Combine(AppContext.BaseDirectory, "vectors", name);
            return File.ReadAllLines(path)
                .Where(static line => line.Contains('=', StringComparison.Ordinal))
                .Select(static line => line.Split('=', 2))
                .ToDictionary(static parts => parts[0], static parts => parts[1]);
        }

        private sealed class NistAesCtrDrbg
        {
            private readonly byte[] key = new byte[32];
            private readonly byte[] value = new byte[16];

            public NistAesCtrDrbg(byte[] seed)
            {
                Span<byte> seedMaterial = stackalloc byte[48];
                seed.AsSpan().CopyTo(seedMaterial);
                this.key.AsSpan().Clear();
                this.value.AsSpan().Clear();
                Update(seedMaterial);
            }

            public void Fill(Span<byte> destination)
            {
                var block = new byte[16];
                while (!destination.IsEmpty)
                {
                    Increment(this.value);
                    using var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.None;
                    using var encryptor = aes.CreateEncryptor(this.key, null);
                    encryptor.TransformBlock(this.value, 0, this.value.Length, block, 0);
                    var count = Math.Min(destination.Length, block.Length);
                    block[..count].CopyTo(destination);
                    destination = destination[count..];
                }

                Update(default);
            }

            private void Update(ReadOnlySpan<byte> providedData)
            {
                var temporary = new byte[48];
                for (var index = 0; index < 3; index++)
                {
                    Increment(this.value);
                    using var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.None;
                    using var encryptor = aes.CreateEncryptor(this.key, null);
                    var output = new byte[16];
                    encryptor.TransformBlock(
                        this.value,
                        0,
                        this.value.Length,
                        output,
                        0);
                    output.CopyTo(temporary, index * 16);
                }

                if (!providedData.IsEmpty)
                {
                    for (var index = 0; index < temporary.Length; index++)
                    {
                        temporary[index] ^= providedData[index];
                    }
                }

                temporary[..32].CopyTo(this.key);
                temporary[32..].CopyTo(this.value);
            }

            private static void Increment(byte[] counter)
            {
                for (var index = counter.Length - 1; index >= 0; index--)
                {
                    if (counter[index] == 0xff)
                    {
                        counter[index] = 0;
                        continue;
                    }

                    counter[index]++;
                    return;
                }
            }
        }
    }

}
