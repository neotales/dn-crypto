namespace Neotales.Crypto.Tests
{

    public class Poly1305Tests
    {
        [Fact]
        public void ComputeTag_Matches_Rfc8439_Vector()
        {
            var key = Convert.FromHexString(
                "85D6BE7857556D337F4452FE42D506A8" +
                "0103808AFB0DB2FD4ABFF6AF4149F51B");
            var message = "Cryptographic Forum Research Group"u8;

            var tag = Poly1305.ComputeTag(key, message);

            Assert.Equal("A8061DC1305136C6C22B8BAF0C0127A9", Convert.ToHexString(tag));
        }

        [Fact]
        public void ComputeTag_Writes_To_A_Caller_Buffer()
        {
            var key = new byte[Poly1305.KeySizeInBytes];
            var tag = Enumerable.Repeat((byte)0xff, Poly1305.TagSizeInBytes).ToArray();

            Poly1305.ComputeTag(key, "message"u8, tag);

            Assert.NotEqual(Enumerable.Repeat((byte)0xff, Poly1305.TagSizeInBytes), tag);
        }

        [Fact]
        public void ComputeTag_Rejects_Invalid_Key_And_Tag_Lengths()
        {
            Assert.Throws<ArgumentException>(() => Poly1305.ComputeTag(new byte[Poly1305.KeySizeInBytes - 1], "message"u8, new byte[Poly1305.TagSizeInBytes]));
            Assert.Throws<ArgumentException>(() => Poly1305.ComputeTag(new byte[Poly1305.KeySizeInBytes], "message"u8, new byte[Poly1305.TagSizeInBytes - 1]));
        }
    }

}
