using System.Text;

namespace Neotales.Crypto
{

    /// <summary>
    /// Text and comparison helpers over <see cref="IEncryptionProvider"/>.
    /// </summary>
    public static class EncryptionExtensions
    {
        /// <summary>
        /// Compares two byte lists without exiting early on the first difference.
        /// </summary>
        /// <param name="left">The left list.</param>
        /// <param name="right">The right list.</param>
        /// <returns><see langword="true"/> when the lists are equal.</returns>
        /// <remarks>
        /// The loop runs over the shorter of the two and the lengths are folded into the
        /// same accumulator, so neither a length difference nor an early byte difference
        /// is a faster path. Use this rather than <see cref="Enumerable.SequenceEqual{T}(IEnumerable{T}, IEnumerable{T})"/> or
        /// <see cref="IList{T}"/> when comparing a tag or a digest, where the
        /// length of the match is a leak.
        /// </remarks>
        public static bool SlowEquals(this IList<byte> left, IList<byte> right)
        {
            var l = Math.Min(left.Count, right.Count);
            uint diff = (uint)left.Count ^ (uint)right.Count;
            for (int i = 0; i < l; i++)
            {
                diff |= (uint)(left[i] ^ right[i]);
            }

            return diff == 0;
        }

        /// <summary>
        /// Compares two spans without exiting early on the first difference.
        /// </summary>
        /// <param name="left">The left span.</param>
        /// <param name="right">The right span.</param>
        /// <returns><see langword="true"/> when the spans are equal.</returns>
        /// <remarks>
        /// The loop runs over the shorter of the two, so a length difference is reported
        /// as inequality rather than as an exception.
        /// </remarks>
        public static bool SlowEquals(this Span<byte> left, Span<byte> right)
        {
            var l = Math.Min(left.Length, right.Length);
            uint diff = (uint)left.Length ^ (uint)right.Length;
            for (int i = 0; i < l; i++)
            {
                diff |= (uint)(left[i] ^ right[i]);
            }

            return diff == 0;
        }

        /// <summary>
        /// Compares two spans without exiting early on the first difference.
        /// </summary>
        /// <param name="left">The left span.</param>
        /// <param name="right">The right span.</param>
        /// <returns><see langword="true"/> when the spans are equal.</returns>
        public static bool SlowEquals(this ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            var l = Math.Min(left.Length, right.Length);
            uint diff = (uint)left.Length ^ (uint)right.Length;
            for (int i = 0; i < l; i++)
            {
                diff |= (uint)(left[i] ^ right[i]);
            }

            return diff == 0;
        }

        /// <summary>
        /// Encrypts a string and returns base64.
        /// </summary>
        /// <param name="provider">The provider that does the encryption.</param>
        /// <param name="data">The text to encrypt.</param>
        /// <param name="encoding">
        /// The encoding to encode the text with, or <see langword="null"/> for
        /// <see cref="EncryptionUtil.DefaultEncoding"/>. The same encoding must be passed
        /// to <see cref="Decrypt"/> to read the value back.
        /// </param>
        /// <returns>The ciphertext, base64 encoded.</returns>
        /// <remarks>
        /// The plaintext array and the ciphertext array are both cleared before this
        /// member returns. The returned string is ordinary managed memory and the
        /// ciphertext in it is safe to store; the plaintext never becomes one.
        /// </remarks>
        public static string Encrypt(this IEncryptionProvider provider, string data, Encoding? encoding = null)
        {
            encoding ??= EncryptionUtil.DefaultEncoding;
            var bytes = encoding.GetBytes(data);

            var encrypted = provider.Encrypt(bytes);
            var base64 = Convert.ToBase64String(encrypted);
            Array.Clear(bytes, 0, bytes.Length);
            Array.Clear(encrypted, 0, encrypted.Length);

            return base64;
        }

        /// <summary>
        /// Decrypts a base64 string produced by <see cref="Encrypt"/>.
        /// </summary>
        /// <param name="provider">The provider that does the decryption.</param>
        /// <param name="encryptedData">The base64 ciphertext.</param>
        /// <param name="encoding">
        /// The encoding to decode the plaintext with, or <see langword="null"/> for
        /// <see cref="EncryptionUtil.DefaultEncoding"/>.
        /// </param>
        /// <returns>The plaintext.</returns>
        /// <remarks>
        /// <para>
        /// The decoded ciphertext and the plaintext array are both cleared before this
        /// member returns. The returned string is ordinary managed memory: it is the
        /// caller's to clear, and a caller that cannot afford that should keep the
        /// provider's byte array overload and use
        /// <see cref="MemoryProtectedText"/> for the value.
        /// </para>
        /// <para>
        /// A wrong key, a truncated value or a corrupted value all surface as an
        /// exception from the provider rather than as a wrong answer, because the
        /// provider authenticates.
        /// </para>
        /// </remarks>
        public static string Decrypt(this IEncryptionProvider provider, string encryptedData, Encoding? encoding = null)
        {
            encoding ??= EncryptionUtil.DefaultEncoding;
            var bytes = Convert.FromBase64String(encryptedData);

            var decrypted = provider.Decrypt(bytes);
            var data = encoding.GetString(decrypted);
            Array.Clear(bytes, 0, bytes.Length);
            Array.Clear(decrypted, 0, decrypted.Length);

            return data;
        }
    }
}
