using System.Text;

namespace Neotales.Crypto.Tests
{

    public class Sha3_224Tests
    {
        [Theory]
        [InlineData("", "6B4E03423667DBB73B6E15454F0EB1ABD4597F9A1B078E3F5B5A6BC7")]
        [InlineData("abc", "E642824C3F8CF24AD09234EE7D3C766FC9A3A5168D0C94AD73B46FDF")]
        [InlineData(
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "8A24108B154ADA21C9FD5574494479BA5C7E7AB76EF264EAD0FCCE33")]
        public void ComputeHash_Matches_Fips202_Vectors(string input, string expected)
        {
            using var hash = new Sha3_224();

            Assert.Equal(expected, Convert.ToHexString(hash.ComputeHash(Encoding.UTF8.GetBytes(input))));
        }

        [Fact]
        public void Provides_Streaming_And_Caller_Buffer_APIs()
        {
            using var hash = new Sha3_224();
            var first = "ab"u8.ToArray();
            var second = "c"u8.ToArray();
            var output = new byte[28];

            hash.TransformBlock(first, 0, first.Length, null, 0);
            hash.TransformFinalBlock(second, 0, second.Length);

            Assert.Equal("E642824C3F8CF24AD09234EE7D3C766FC9A3A5168D0C94AD73B46FDF",
                Convert.ToHexString(hash.Hash!));
            Assert.True(Sha3_224.TryHashData("abc"u8, output, out var written));
            Assert.Equal(28, written);
            Assert.Equal(Sha3_224.HashData("abc"u8), output);
        }

        [Fact]
        public void Handles_Full_And_Partial_Rate_Blocks()
        {
            var fullBlock = Enumerable.Repeat((byte)'a', 144).ToArray();
            var nextBlock = Enumerable.Repeat((byte)'a', 145).ToArray();

            Assert.Equal("F9019111996DCF160E284E320FD6D8825CABCD41A5FFDC4C5E9D64B6",
                Convert.ToHexString(Sha3_224.HashData(fullBlock)));
            Assert.Equal("7F0521C84AEACC8A46ABA17171ACBDD22522509A71C663257FBDEE0E",
                Convert.ToHexString(Sha3_224.HashData(nextBlock)));
        }

        [Fact]
        public void HashType_Provides_Hmac()
        {
            var key = Enumerable.Repeat((byte)0x0b, 20).ToArray();

            Assert.True(HashType.SHA3_224.IsValid());
            Assert.True(HashType.SHA3_224.SupportsHmac());
            Assert.Equal("3B16546BBC7BE2706A031DCAFD56373D9884367641D8C59AF3C860F7",
                Convert.ToHexString(HashType.SHA3_224.ComputeHmac(key, "Hi There"u8.ToArray())));
        }

        [Fact]
        public void Hmac_Handles_Long_Keys_And_Reuses_Its_Streaming_State()
        {
            var key = Enumerable.Repeat((byte)0xaa, 145).ToArray();
            var message = "Test Using Larger Than Block-Size Key - Hash Key First"u8.ToArray();
            using var hmac = new HmacSha3_224(key);

            Assert.Equal("013F59AAC584F32F68AA3A403C7F6F6C45FC53E205DDD31B6AD2C707",
                Convert.ToHexString(hmac.ComputeHash(message)));
            Assert.Equal("013F59AAC584F32F68AA3A403C7F6F6C45FC53E205DDD31B6AD2C707",
                Convert.ToHexString(hmac.ComputeHash(message)));
        }
    }

}
