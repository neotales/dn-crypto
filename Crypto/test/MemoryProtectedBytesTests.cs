namespace Neotales.Crypto.Tests
{

    public class MemoryProtectedBytesTests
    {
        [Fact]
        public void Protected_Bytes_Round_Trip_After_Separate_Pooled_Nonce_Rentals()
        {
            using var first = new MemoryProtectedBytes("first secret"u8);
            using var second = new MemoryProtectedBytes("second secret"u8);

            Assert.Equal("first secret"u8.ToArray(), first.ToArray());
            Assert.Equal("second secret"u8.ToArray(), second.ToArray());
            Assert.Equal("first secret"u8.ToArray(), first.ToArray());
        }

        [Fact]
        public void Reading_an_unprotected_value_does_not_erase_the_stored_value()
        {
            using var value = new MemoryProtectedBytes("plain text"u8, encrypt: false);

            Assert.Equal("plain text"u8.ToArray(), value.ToArray());
            Assert.Equal("plain text"u8.ToArray(), value.ToArray());
            Assert.True(value.Equals("plain text"u8));
        }

        [Fact]
        public void Equality_does_not_need_a_plaintext_digest()
        {
            using var left = new MemoryProtectedBytes("same secret"u8);
            using var right = new MemoryProtectedBytes("same secret"u8);
            using var other = new MemoryProtectedBytes("other secret"u8);

            Assert.True(left.Equals(right));
            Assert.True(left == right);
            Assert.Equal(left.GetHashCode(), right.GetHashCode());
            Assert.False(left.Equals(other));
            Assert.False(left.Equals("different secret"u8));
        }

        [Fact]
        public void Finalizer_Dispose_Path_Marks_Value_Disposed()
        {
            var value = new FinalizerPathBytes("finalizer secret"u8);

            value.DisposeFromFinalizer();

            Assert.Throws<ObjectDisposedException>(value.ToArray);
        }

        private sealed class FinalizerPathBytes : MemoryProtectedBytes
        {
            public FinalizerPathBytes(ReadOnlySpan<byte> bytes)
                : base(bytes)
            {
            }

            public void DisposeFromFinalizer()
            {
                base.Dispose(false);
            }
        }
    }

}
