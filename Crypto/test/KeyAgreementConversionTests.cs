using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class KeyAgreementConversionTests
    {
        [Fact]
        public void TryConvertPublicKey_Converts_Rfc8032_BasePoint()
        {
            var ed25519PublicKey = Convert.FromHexString(
                "5866666666666666666666666666666666666666666666666666666666666666");
            var x25519PublicKey = new byte[32];

            Assert.True(KeyAgreement.TryConvertPublicKey(
                DigitalSignatureAlgorithm.Ed25519,
                KeyAgreementAlgorithm.X25519,
                ed25519PublicKey,
                x25519PublicKey));
            Assert.Equal(Convert.FromHexString(
                "0900000000000000000000000000000000000000000000000000000000000000"),
                x25519PublicKey);
        }

        [Fact]
        public void TryConvertPublicKey_Rejects_Invalid_And_SmallOrder_Points()
        {
            var destination = Enumerable.Repeat((byte)0xa5, 32).ToArray();
            var identity = new byte[32];
            identity[0] = 1;

            Assert.False(KeyAgreement.TryConvertPublicKey(DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519, identity, destination));
            Assert.Equal(new byte[32], destination);
        }

        [Fact]
        public void TryConvertPublicKey_Rejects_Invalid_Destination_Length()
        {
            Assert.Throws<ArgumentException>(() => KeyAgreement.TryConvertPublicKey(
                DigitalSignatureAlgorithm.Ed25519,
                KeyAgreementAlgorithm.X25519,
                new byte[31],
                new byte[31]));
        }

        [Fact]
        public void ConvertPrivateKey_Uses_Ed25519_To_X25519_Clamping()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var converted = new byte[32];
            var expected = SHA512.HashData(seed);

            expected[0] &= 248;
            expected[31] &= 127;
            expected[31] |= 64;

            try
            {
                KeyAgreement.ConvertPrivateKey(DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519, seed, converted);
                Assert.Equal(expected.AsSpan(0, 32).ToArray(), converted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expected);
            }
        }
    }

}
