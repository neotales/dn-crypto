using System.Text;

namespace Neotales.Crypto.Tests
{

    public class MemoryProtectedTextTests
    {
        [Fact]
        public void Byte_Constructor_Protects_And_Round_Trips_Without_Reinitializing()
        {
            var bytes = "protected text"u8.ToArray();
            using var text = new MemoryProtectedText(bytes, Encoding.UTF8, encrypt: true);

            Assert.Equal(bytes, text.ToByteSpan().ToArray());
            Assert.Equal(bytes, text.ToByteSpan().ToArray());
            Assert.True(text.Equals("protected text"));
        }

        [Fact]
        public void Text_is_protected_by_default()
        {
            using var text = new MemoryProtectedText("protected text");

            Assert.True(text.IsProtected);
        }

        [Fact]
        public void Reading_does_not_erase_the_stored_value()
        {
            using var text = new MemoryProtectedText("protected text");

            Assert.Equal("protected text", text.ToString(true));
            Assert.True(text.IsProtected);
            Assert.Equal("protected text", text.ToString(true));
            Assert.Equal("protected text"u8.ToArray(), text.ToByteSpan().ToArray());
        }

        [Fact]
        public void Reading_an_unprotected_value_does_not_erase_the_stored_value()
        {
            using var text = new MemoryProtectedText(
                "plain text"u8.ToArray(),
                Encoding.UTF8,
                encrypt: false);

            Assert.Equal("plain text", text.ToString(true));
            Assert.Equal("plain text", text.ToString(true));
            Assert.Equal("plain text"u8.ToArray(), text.ToByteSpan().ToArray());
        }

        [Fact]
        public void Too_small_destination_leaves_the_stored_value_intact()
        {
            using var text = new MemoryProtectedText("protected text");

            Assert.Throws<ArgumentException>(() => text.CopyTo(new char[4]));

            Assert.Equal("protected text", text.ToString(true));
        }

        [Fact]
        public void Equality_and_hash_code_use_the_same_protection_state()
        {
            using var first = new MemoryProtectedText("same text");
            using var equal = new MemoryProtectedText("same text");
            using var unprotected = new MemoryProtectedText(
                "same text"u8.ToArray(),
                Encoding.UTF8,
                encrypt: false);

            Assert.True(first.Equals(equal));
            Assert.Equal(first.GetHashCode(), equal.GetHashCode());
            var lookup = new Dictionary<MemoryProtectedText, int> { [first] = 1 };
            Assert.True(lookup.ContainsKey(equal));
            Assert.False(first.Equals(unprotected));
        }

        [Fact]
        public void The_same_bytes_in_different_encodings_are_not_equal()
        {
            var bytes = new byte[] { 0x41, 0x00 };
            using var utf16 = new MemoryProtectedText(bytes, Encoding.Unicode, encrypt: true);
            using var utf8 = new MemoryProtectedText(bytes, Encoding.UTF8, encrypt: true);

            Assert.NotEqual(utf16.Length, utf8.Length);
            Assert.False(utf16.Equals(utf8));
        }

        [Fact]
        public void Finalizer_Dispose_Path_Marks_Value_Disposed()
        {
            var text = new FinalizerPathText("finalizer secret");

            text.DisposeFromFinalizer();

            Assert.Throws<ObjectDisposedException>(text.ToArray);
        }

        private sealed class FinalizerPathText : MemoryProtectedText
        {
            public FinalizerPathText(string value)
                : base(value)
            {
            }

            public void DisposeFromFinalizer()
            {
                base.Dispose(false);
            }
        }
    }

}
