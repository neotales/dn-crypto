using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class Salsa20StreamCipherTests
    {
        [Fact]
        public void Transform_Matches_Estream_Set_6_Vector()
        {
            // Go x/crypto retains this eSTREAM set 6 Salsa20/20 vector.
            var key = Convert.FromHexString(
                "0053A6F94C9FF24598EB3E91E4378ADD3083D6297CCF2275C81B6EC11467BA0D");
            var nonce = Convert.FromHexString("0D74DB42A91077DE");
            var expected = Convert.FromHexString(
                "C349B6A51A3EC9B712EAED3F90D8BCEE69B7628645F251A996F55260C62EF31F" +
                "D6C6B0AEA94E136C9D984AD2DF3578F78E457527B03A0450580DD874F63B1AB9");
            var ciphertext = new byte[128 * 1024];
            Span<byte> checksum = stackalloc byte[64];

            using var cipher = new Salsa20StreamCipher(key, nonce);
            cipher.Transform(ciphertext);

            foreach (var block in ciphertext.Chunk(64))
            {
                for (var index = 0; index < checksum.Length; index++)
                {
                    checksum[index] ^= block[index];
                }
            }

            Assert.Equal(expected, checksum.ToArray());
        }

        [Fact]
        public void Transform_Preserves_Position_Across_Calls()
        {
            var expected = "a stream cipher must preserve partial-block position"u8.ToArray();
            var split = expected.ToArray();

            using var single = new Salsa20StreamCipher(new byte[32], new byte[8]);
            using var multiple = new Salsa20StreamCipher(new byte[32], new byte[8]);
            single.Transform(expected);
            multiple.Transform(split.AsSpan(0, 17));
            multiple.Transform(split.AsSpan(17));

            Assert.Equal(expected, split);
        }

        [Fact]
        public void Transform_Rejects_Counter_Reuse_After_Last_Block()
        {
            using var cipher = new Salsa20StreamCipher(new byte[32], new byte[8], initialCounter: ulong.MaxValue);
            var lastBlock = new byte[64];

            cipher.Transform(lastBlock);

            Assert.Throws<CryptographicException>(() => cipher.Transform(new byte[1]));
        }

        [Fact]
        public void Transform_Does_Not_Allocate_After_Warmup()
        {
            using var cipher = new Salsa20StreamCipher(new byte[32], new byte[8]);
            var first = new byte[64];
            var second = new byte[64];

            cipher.Transform(first);
            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();

            cipher.Transform(second);

            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();
            Assert.Equal(allocatedBefore, allocatedAfter);
        }
    }

}
