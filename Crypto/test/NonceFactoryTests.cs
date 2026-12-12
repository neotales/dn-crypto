namespace Neotales.Crypto.Tests
{

    public class NonceFactoryTests
    {
        [Fact]
        public void Generate_Returns_Correct_Size()
        {
            var nonce = NonceFactory.Generate(16);
            Assert.Equal(16, nonce.Length);
        }

        [Fact]
        public void Generate_Default_Size_Is_8()
        {
            var nonce = NonceFactory.Generate();
            Assert.Equal(8, nonce.Length);
        }

        [Fact]
        public void Generate_Returns_Unique_Values()
        {
            var nonce1 = NonceFactory.Generate();
            var nonce2 = NonceFactory.Generate();
            Assert.NotEqual(nonce1, nonce2);
        }

        [Fact]
        public void Remove_Does_Not_Track_Generated_Nonces()
        {
            var nonce = NonceFactory.Generate();
            Assert.False(NonceFactory.Remove(nonce));
        }

        [Fact]
        public void Remove_Returns_False_For_Unknown_Nonce()
        {
            var nonce = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
            Assert.False(NonceFactory.Remove(nonce));
        }

        [Fact]
        public void Clear_Is_Idempotent()
        {
            NonceFactory.Generate();
            NonceFactory.Clear();
            NonceFactory.Clear(clearArray: true);
            Assert.False(NonceFactory.Remove([1, 2, 3, 4, 5, 6, 7, 8]));
        }

        [Fact]
        public void Generate_Does_Not_Produce_Duplicates()
        {
            var nonces = new List<byte[]>();
            for (int i = 0; i < 100; i++)
            {
                var nonce = NonceFactory.Generate(4);
                Assert.DoesNotContain(nonce, nonces, new ByteArrayComparer());
                nonces.Add(nonce);
            }
        }

        private sealed class ByteArrayComparer : IEqualityComparer<byte[]>
        {
            public bool Equals(byte[]? x, byte[]? y)
            {
                if (x is null || y is null)
                    return x == y;
                return x.SequenceEqual(y);
            }

            public int GetHashCode(byte[] obj) => obj.Length;
        }
    }

}
