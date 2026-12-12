using System.Text;

namespace Neotales.Crypto.Tests
{

    public class Sha512TruncatedTests
    {
        [Theory]
        [InlineData("", "6ED0DD02806FA89E25DE060C19D3AC86CABB87D6A0DDD05C333B84F4")]
        [InlineData("abc", "4634270F707B6A54DAAE7530460842E20E37ED265CEEE9A43E8924AA")]
        [InlineData(
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "E5302D6D54BB242275D1E7622D68DF6EB02DEDD13F564C13DBDA2174")]
        public void Sha512_224_Matches_Fips180_4_Vectors(string input, string expected)
        {
            using var hash = new Sha512_224();

            Assert.Equal(expected, Convert.ToHexString(hash.ComputeHash(Encoding.UTF8.GetBytes(input))));
        }

        [Theory]
        [InlineData("", "C672B8D1EF56ED28AB87C3622C5114069BDD3AD7B8F9737498D0C01ECEF0967A")]
        [InlineData("abc", "53048E2681941EF99B2E29B76B4C7DABE4C2D0C634FC6D46E0E2F13107E7AF23")]
        [InlineData(
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "BDE8E1F9F19BB9FD3406C90EC6BC47BD36D8ADA9F11880DBC8A22A7078B6A461")]
        public void Sha512_256_Matches_Fips180_4_Vectors(string input, string expected)
        {
            using var hash = new Sha512_256();

            Assert.Equal(expected, Convert.ToHexString(hash.ComputeHash(Encoding.UTF8.GetBytes(input))));
        }

        [Fact]
        public void Sha512_224_Provides_Streaming_And_Caller_Buffer_APIs()
        {
            using var hash = new Sha512_224();
            var first = "ab"u8.ToArray();
            var second = "c"u8.ToArray();
            var output = new byte[28];

            hash.TransformBlock(first, 0, first.Length, null, 0);
            hash.TransformFinalBlock(second, 0, second.Length);

            Assert.Equal("4634270F707B6A54DAAE7530460842E20E37ED265CEEE9A43E8924AA",
                Convert.ToHexString(hash.Hash!));
            Assert.True(Sha512_224.TryHashData("abc"u8, output, out var written));
            Assert.Equal(28, written);
        }

        [Fact]
        public void Sha512_256_Provides_One_Shot_And_Caller_Buffer_APIs()
        {
            var expected = Convert.FromHexString(
                "53048E2681941EF99B2E29B76B4C7DABE4C2D0C634FC6D46E0E2F13107E7AF23");
            var output = new byte[32];

            Assert.Equal(expected, Sha512_256.HashData("abc"u8));
            Assert.True(Sha512_256.TryHashData("abc"u8, output, out var written));
            Assert.Equal(expected.Length, written);
            Assert.Equal(expected, output);
        }

        [Fact]
        public void HashType_Provides_Hmac_For_Sha512_Truncated_Variants()
        {
            var key = Enumerable.Repeat((byte)0x0b, 20).ToArray();

            Assert.True(HashType.SHA512_224.IsValid());
            Assert.True(HashType.SHA512_224.SupportsHmac());
            Assert.True(HashType.SHA512_256.SupportsHmac());
            Assert.Equal(HashType.SHA512_224, HashType.FromName("SHA512/224"));
            Assert.Equal(HashType.SHA512_256, HashType.FromId(17));
            Assert.Equal("B244BA01307C0E7A8CCAAD13B1067A4CF6B961FE0C6A20BDA3D92039",
                Convert.ToHexString(HashType.SHA512_224.ComputeHmac(key, "Hi There"u8.ToArray())));
            Assert.Equal(
                "9F9126C3D9C3C330D760425CA8A217E31FEAE31BFE70196FF81642B868402EAB",
                Convert.ToHexString(HashType.SHA512_256.ComputeHmac(key, "Hi There"u8.ToArray())));
        }

        [Fact]
        public void Hmac_Handles_Long_Keys_And_Reuses_Its_Streaming_State()
        {
            var key = Enumerable.Repeat((byte)0xaa, 131).ToArray();
            var message = "Test Using Larger Than Block-Size Key - Hash Key First"u8.ToArray();
            using var hmac224 = new HmacSha512_224(key);
            using var hmac256 = new HmacSha512_256(key);

            Assert.Equal("29BEF8CE88B54D4226C3C7718EA9E32ACE2429026F089E38CEA9AEDA",
                Convert.ToHexString(hmac224.ComputeHash(message)));
            Assert.Equal("29BEF8CE88B54D4226C3C7718EA9E32ACE2429026F089E38CEA9AEDA",
                Convert.ToHexString(hmac224.ComputeHash(message)));
            Assert.Equal("87123C45F7C537A404F8F47CDBEDDA1FC9BEC60EEB971982CE7EF10E774E6539",
                Convert.ToHexString(hmac256.ComputeHash(message)));
            Assert.Equal("87123C45F7C537A404F8F47CDBEDDA1FC9BEC60EEB971982CE7EF10E774E6539",
                Convert.ToHexString(hmac256.ComputeHash(message)));
        }
    }

}
