using System.Security.Cryptography;
using System.Text;

namespace Neotales.Crypto.Tests
{

    public class ChaCha20StreamCipherTests
    {
        [Fact]
        public void Transform_Matches_Rfc8439_Section_2_4_2()
        {
            var key = Convert.FromHexString(
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
            var nonce = Convert.FromHexString("000000000000004A00000000");
            var plaintext = Encoding.UTF8.GetBytes(
                "Ladies and Gentlemen of the class of '99: If I could offer you only one " +
                "tip for the future, sunscreen would be it.");
            var expected = Convert.FromHexString(
                "6E2E359A2568F98041BA0728DD0D6981E97E7AEC1D4360C20A27AFCCFD9FAE0B" +
                "F91B65C5524733AB8F593DABCD62B3571639D624E65152AB8F530C359F0861D8" +
                "07CA0DBF500D6A6156A38E088A22B65E52BC514D16CCF806818CE91AB7793736" +
                "5AF90BBF74A35BE6B40B8EEDF2785E42874D");

            using var cipher = new ChaCha20StreamCipher(key, nonce, initialCounter: 1);
            cipher.Transform(plaintext);

            Assert.Equal(expected, plaintext);
        }

        [Fact]
        public void Transform_Rejects_Counter_Reuse_After_Last_Block()
        {
            using var cipher = new ChaCha20StreamCipher(new byte[32], new byte[12], initialCounter: uint.MaxValue);
            var lastBlock = new byte[64];

            cipher.Transform(lastBlock);

            Assert.Throws<CryptographicException>(() => cipher.Transform(new byte[1]));
        }

        [Fact]
        public void Transform_Does_Not_Allocate_After_Warmup()
        {
            using var cipher = new ChaCha20StreamCipher(new byte[32], new byte[12]);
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
