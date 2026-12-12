using System.Text;

namespace Neotales.Crypto.Tests
{

    public class Sha224Tests
    {
        [Theory]
        [InlineData("", "D14A028C2A3A2BC9476102BB288234C415A2B01F828EA62AC5B3E42F")]
        [InlineData("abc", "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7")]
        [InlineData("abcdef", "7043631CB415556A275A4EBECB802C74EE9F6153908E1792A90B6A98")]
        [InlineData(
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "75388B16512776CC5DBA5DA1FD890150B0C6455CB4F58B1952522525")]
        public void ComputeHash_Matches_Fips180_4_Vectors(string input, string expected)
        {
            using var hash = new Sha224();

            Assert.Equal(expected, Convert.ToHexString(hash.ComputeHash(Encoding.UTF8.GetBytes(input))));
        }

        [Fact]
        public void TransformBlock_Matches_One_Shot_Hashing()
        {
            using var hash = new Sha224();
            var first = "abc"u8.ToArray();
            var second = "def"u8.ToArray();

            hash.TransformBlock(first, 0, first.Length, null, 0);
            hash.TransformFinalBlock(second, 0, second.Length);

            Assert.Equal("7043631CB415556A275A4EBECB802C74EE9F6153908E1792A90B6A98", Convert.ToHexString(hash.Hash!));
        }

        [Fact]
        public void TryComputeHash_Writes_To_A_Caller_Buffer()
        {
            using var hash = new Sha224();
            var output = new byte[28];

            Assert.True(hash.TryComputeHash("abc"u8, output, out var written));
            Assert.Equal(28, written);
            Assert.Equal("23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7", Convert.ToHexString(output));
        }

        [Fact]
        public void HashData_Provides_One_Shot_And_Caller_Buffer_APIs()
        {
            var expected = Convert.FromHexString(
                "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7");
            var output = new byte[28];

            Assert.Equal(expected, Sha224.HashData("abc"u8));
            Assert.True(Sha224.TryHashData("abc"u8, output, out var written));
            Assert.Equal(expected.Length, written);
            Assert.Equal(expected, output);
        }

        [Fact]
        public void Hmac_Matches_Rfc4231_Test_Case_One()
        {
            var key = Enumerable.Repeat((byte)0x0b, 20).ToArray();
            var expected = "896FB1128ABBD F196832107CD49DF33F47B4B1169912BA4F53684B22"
                .Replace(" ", string.Empty, StringComparison.Ordinal);

            Assert.True(HashType.SHA224.IsValid());
            Assert.True(HashType.SHA224.SupportsHmac());
            var actual = HashType.SHA224.ComputeHmac(key, "Hi There"u8.ToArray());

            Assert.Equal(expected, Convert.ToHexString(actual));
        }

        [Fact]
        public void Hmac_Streams_Input_Without_Changing_The_Output()
        {
            using var hmac = new HmacSha224("key"u8);
            var first = "a"u8.ToArray();
            var second = "bc"u8.ToArray();

            hmac.TransformBlock(first, 0, first.Length, null, 0);
            hmac.TransformFinalBlock(second, 0, second.Length);

            Assert.Equal(
                "F524670B7E34F31467DE0AA96593861CF65117D414FB2D86158D760E",
                Convert.ToHexString(hmac.Hash!));
        }

        [Fact]
        public void Hmac_Hashes_Keys_Larger_Than_The_Block()
        {
            var key = Enumerable.Repeat((byte)0xaa, 131).ToArray();

            var actual = HashType.SHA224.ComputeHmac(key, "Test Using Larger Than Block-Size Key - Hash Key First"u8.ToArray());

            Assert.Equal("95E9A0DB962095ADAEBE9B2D6F0DBCE2D499F112F2D2B7273FA6870E", Convert.ToHexString(actual));
        }

        [Fact]
        public void Hmac_Can_Be_Reused_After_Finalization()
        {
            using var hmac = new HmacSha224("key"u8);
            var expected = Convert.FromHexString(
                "F524670B7E34F31467DE0AA96593861CF65117D414FB2D86158D760E");

            Assert.Equal(expected, hmac.ComputeHash("abc"u8.ToArray()));
            Assert.Equal(expected, hmac.ComputeHash("abc"u8.ToArray()));
        }

        [Fact]
        public void Hmac_Key_Replacement_Resets_The_Streaming_State()
        {
            using var hmac = new HmacSha224("old-key"u8);
            var newKey = "new-key"u8.ToArray();

            hmac.TransformBlock("partial"u8.ToArray(), 0, 7, null, 0);
            hmac.Key = newKey;

            Assert.Equal(
                HashType.SHA224.ComputeHmac(newKey, "message"u8.ToArray()),
                hmac.ComputeHash("message"u8.ToArray()));
        }
    }

}
