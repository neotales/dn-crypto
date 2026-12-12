using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// The two primitives the age format uses over and over: HKDF-SHA256 with an
    /// ASCII info string, and ChaCha20-Poly1305 with an all zero nonce.
    /// </summary>
    /// <remarks>
    /// The all zero nonce is not a shortcut. age wraps a 16-byte file key with
    /// ChaCha20-Poly1305, and a file key is used once, so the nonce never repeats
    /// for a given key; the header MAC and the payload key are both HKDF outputs of
    /// that same file key.
    /// </remarks>
    internal static class CryptoPrimitives
    {
        private static readonly byte[] empty = [];
        private static readonly byte[] emptyNonce = new byte[12];

        /// <summary>
        /// Derives key material with HKDF-SHA256 and an ASCII info string.
        /// </summary>
        /// <param name="ikm">The input key material.</param>
        /// <param name="salt">The extract salt.</param>
        /// <param name="info">The expand context, encoded as ASCII.</param>
        /// <param name="length">The requested output length.</param>
        /// <returns>The derived key material.</returns>
        public static byte[] Hkdf(byte[] ikm, byte[] salt, string info, int length = 32)
        {
            return Neotales.Crypto.Hkdf.DeriveKey(HashAlgorithmName.SHA256, ikm, salt, Encoding.ASCII.GetBytes(info), length);
        }

        /// <summary>
        /// Derives key material with HKDF-SHA256, an empty salt, and an ASCII info
        /// string.
        /// </summary>
        /// <param name="ikm">The input key material.</param>
        /// <param name="info">The expand context, encoded as ASCII.</param>
        /// <param name="length">The requested output length.</param>
        /// <returns>The derived key material.</returns>
        public static byte[] Hkdf(byte[] ikm, string info, int length = 32)
        {
            return Hkdf(ikm, empty, info, length);
        }

        /// <summary>
        /// Encrypts with ChaCha20-Poly1305 under an all zero nonce.
        /// </summary>
        /// <param name="key">The 32-byte key.</param>
        /// <param name="plaintext">The bytes to encrypt.</param>
        /// <returns>The ciphertext with the 16-byte tag appended.</returns>
        public static byte[] AeadEncrypt(byte[] key, byte[] plaintext)
        {
            return AeadCipher.Encrypt(AeadAlgorithm.ChaCha20Poly1305, key, emptyNonce, plaintext, empty);
        }

        /// <summary>
        /// Decrypts with ChaCha20-Poly1305 under an all zero nonce.
        /// </summary>
        /// <param name="key">The 32-byte key.</param>
        /// <param name="ciphertext">The ciphertext with its 16-byte tag appended.</param>
        /// <returns>The plaintext, or <see langword="null"/> when the tag does not verify.</returns>
        public static byte[]? AeadDecrypt(byte[] key, byte[] ciphertext)
        {
            return AeadCipher.TryDecrypt(AeadAlgorithm.ChaCha20Poly1305, key, emptyNonce, ciphertext, empty, out var plaintext)
                ? plaintext
                : null;
        }
    }
}
