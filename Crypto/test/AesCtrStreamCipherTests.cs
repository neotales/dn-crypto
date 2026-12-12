using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class AesCtrStreamCipherTests
    {
        [Fact]
        public void Transform_Matches_Nist_Sp800_38A_F5_1()
        {
            var key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
            var counter = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF");
            var plaintext = Convert.FromHexString(
                "6BC1BEE22E409F96E93D7E117393172A" +
                "AE2D8A571E03AC9C9EB76FAC45AF8E51" +
                "30C81C46A35CE411E5FBC1191A0A52EF" +
                "F69F2445DF4F9B17AD2B417BE66C3710");
            var expected = Convert.FromHexString(
                "874D6191B620E3261BEF6864990DB6CE" +
                "9806F66B7970FDFF8617187BB9FFFDFF" +
                "5AE4DF3EDBD5D35E5B4F09020DB03EAB" +
                "1E031DDA2FBE03D1792170A0F3009CEE");

            using var cipher = new AesCtrStreamCipher(key, counter);
            cipher.Transform(plaintext);

            Assert.Equal(expected, plaintext);
        }

        [Fact]
        public void Transform_Rejects_Counter_Reuse_After_Last_Block()
        {
            using var cipher = new AesCtrStreamCipher(
                new byte[16],
                [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255]);
            var lastBlock = new byte[16];

            cipher.Transform(lastBlock);

            Assert.Throws<CryptographicException>(() => cipher.Transform(new byte[1]));
        }

        [Fact]
        public void Transform_Does_Not_Allocate_After_Warmup()
        {
            using var cipher = new AesCtrStreamCipher(new byte[16], new byte[16]);
            var first = new byte[16];
            var second = new byte[16];

            cipher.Transform(first);
            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();

            cipher.Transform(second);

            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();
            Assert.Equal(allocatedBefore, allocatedAfter);
        }
    }

}
