using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class Ed25519InteropTests
    {
        [Fact]
        public void Verify_Rejects_NonCanonical_Signature_S()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var publicKey = new byte[32];
            var signature = new byte[64];
            Ed25519Operations.GeneratePublicKey(seed, publicKey);
            Ed25519Operations.Sign([], seed, signature);

            // Add the group order L to S so the encoding is non-canonical.
            AddGroupOrder(signature.AsSpan(32));

            Assert.False(Ed25519Operations.Verify([], publicKey, signature));
        }

        [Fact]
        public void Randomized_RoundTrips_Sign_And_Verify()
        {
            var random = new Random(335);
            var privateKey = new byte[32];
            var publicKey = new byte[32];
            var signature = new byte[64];

            for (var index = 0; index < 32; index++)
            {
                random.NextBytes(privateKey);
                var message = new byte[random.Next(0, 64)];
                random.NextBytes(message);
                DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, privateKey, publicKey);
                DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, privateKey, signature);
                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature));
            }

            CryptographicOperations.ZeroMemory(privateKey);
        }

        private static void AddGroupOrder(Span<byte> scalar)
        {
            ReadOnlySpan<byte> groupOrder =
            [
                0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
                0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
            ];
            var carry = 0;
            for (var index = 0; index < scalar.Length; index++)
            {
                var value = scalar[index] + groupOrder[index] + carry;
                scalar[index] = (byte)value;
                carry = value >> 8;
            }
        }
    }

}
