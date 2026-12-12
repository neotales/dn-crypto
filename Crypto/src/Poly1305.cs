namespace Neotales.Crypto
{

    /// <summary>
    /// Computes Poly1305 one-time message authentication tags.
    /// </summary>
    public static class Poly1305
    {
        /// <summary>Gets the Poly1305 one-time key size in bytes.</summary>
        public const int KeySizeInBytes = 32;

        /// <summary>Gets the Poly1305 tag size in bytes.</summary>
        public const int TagSizeInBytes = 16;

        /// <summary>
        /// Computes a Poly1305 tag into a caller-provided buffer.
        /// </summary>
        /// <param name="key">The one-time 32-byte authentication key.</param>
        /// <param name="message">The message to authenticate.</param>
        /// <param name="tag">The 16-byte tag destination.</param>
        public static void ComputeTag(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag)
        {
            if (key.Length != KeySizeInBytes)
            {
                throw new ArgumentException("The Poly1305 key must be 32 bytes.", nameof(key));
            }

            if (tag.Length != TagSizeInBytes)
            {
                throw new ArgumentException("The Poly1305 tag must be 16 bytes.", nameof(tag));
            }

            var state = new ChaCha20Poly1305Managed.Poly1305State(key);
            try
            {
                state.Update(message);
                state.Finalize(tag);
            }
            finally
            {
                state.Clear();
            }
        }

        /// <summary>
        /// Computes a Poly1305 tag.
        /// </summary>
        /// <param name="key">The one-time 32-byte authentication key.</param>
        /// <param name="message">The message to authenticate.</param>
        /// <returns>The 16-byte authentication tag.</returns>
        public static byte[] ComputeTag(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message)
        {
            var tag = new byte[TagSizeInBytes];
            ComputeTag(key, message, tag);
            return tag;
        }
    }
}
