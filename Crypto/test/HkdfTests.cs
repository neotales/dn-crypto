using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class HkdfTests
    {
        [Fact]
        public void DeriveKey_Matches_Rfc5869_Sha256_Test_Case_One()
        {
            var inputKeyMaterial = Enumerable.Repeat((byte)0x0b, 22).ToArray();
            var salt = Convert.FromHexString("000102030405060708090A0B0C");
            var info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");

            var actual = Hkdf.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, salt, info, 42);

            Assert.Equal(
                "3CB25F25FAACD57A90434F64D0362F2A" +
                "2D2D0A90CF1A5A4C5DB02D56ECC4C5BF" +
                "34007208D5B887185865",
                Convert.ToHexString(actual));
        }

        [Fact]
        public void DeriveKey_Rejects_An_Empty_Output()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => Hkdf.DeriveKey(HashAlgorithmName.SHA256, "input"u8.ToArray(), [], [], 0));
        }

        [Fact]
        public void DeriveKey_Writes_The_Rfc5869_Vector_To_A_Caller_Buffer()
        {
            var actual = new byte[42];

            Hkdf.DeriveKey(
                HashAlgorithmName.SHA256,
                Enumerable.Repeat((byte)0x0b, 22).ToArray(),
                actual,
                Convert.FromHexString("000102030405060708090A0B0C"),
                Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9"));

            Assert.Equal(
                Convert.FromHexString(
                    "3CB25F25FAACD57A90434F64D0362F2A"
                    + "2D2D0A90CF1A5A4C5DB02D56ECC4C5BF"
                    + "34007208D5B887185865"),
                actual);
        }
    }

}
