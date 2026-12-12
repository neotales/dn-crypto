using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class AesCbcTests
    {
        [Fact]
        public void Encrypt_Matches_Nist_Sp800_38A_F2_1()
        {
            var key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
            var iv = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            var plaintext = Convert.FromHexString(
                "6BC1BEE22E409F96E93D7E117393172A" +
                "AE2D8A571E03AC9C9EB76FAC45AF8E51" +
                "30C81C46A35CE411E5FBC1191A0A52EF" +
                "F69F2445DF4F9B17AD2B417BE66C3710");
            var expected = Convert.FromHexString(
                "7649ABAC8119B246CEE98E9B12E9197D" +
                "5086CB9B507219EE95DB113A917678B2" +
                "73BED6B8E3C1743B7116E69E22229516" +
                "3FF1CAA1681FAC09120ECA307586E1A7");

            var ciphertext = AesCbc.Encrypt(plaintext, key, iv, PaddingMode.None);

            Assert.Equal(expected, ciphertext);
            Assert.Equal(plaintext, AesCbc.Decrypt(ciphertext, key, iv, PaddingMode.None));
        }

        [Fact]
        public void Encrypt_Writes_To_Caller_Destination()
        {
            var plaintext = "span first API"u8;
            var destination = new byte[32];

            var bytesWritten = AesCbc.Encrypt(plaintext, new byte[32], new byte[16], destination);
            var recovered = new byte[plaintext.Length];

            var decryptedBytes = AesCbc.Decrypt(destination.AsSpan(0, bytesWritten), new byte[32], new byte[16], recovered);

            Assert.Equal(plaintext.Length, decryptedBytes);
            Assert.Equal(plaintext.ToArray(), recovered);
        }
    }

}
