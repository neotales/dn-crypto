using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides explicit-key AES-CBC encryption and decryption.
    /// </summary>
    public static class AesCbc
    {
        /// <summary>
        /// Encrypts <paramref name="plaintext"/> using AES-CBC and writes the result to
        /// <paramref name="destination"/>.
        /// </summary>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="key">The 16-, 24-, or 32-byte AES key.</param>
        /// <param name="iv">The 16-byte CBC initialization vector.</param>
        /// <param name="destination">The destination for ciphertext.</param>
        /// <param name="padding">The block padding mode.</param>
        /// <returns>The number of ciphertext bytes written.</returns>
        public static int Encrypt(
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> iv,
            Span<byte> destination,
            PaddingMode padding = PaddingMode.PKCS7)
        {
            using var aes = Create(key, iv);
            if (!aes.TryEncryptCbc(plaintext, iv, destination, out var bytesWritten, padding))
            {
                throw new ArgumentException("The destination is too small.", nameof(destination));
            }

            return bytesWritten;
        }

        /// <summary>
        /// Decrypts <paramref name="ciphertext"/> using AES-CBC and writes the result to
        /// <paramref name="destination"/>.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decrypt.</param>
        /// <param name="key">The 16-, 24-, or 32-byte AES key.</param>
        /// <param name="iv">The 16-byte CBC initialization vector.</param>
        /// <param name="destination">The destination for plaintext.</param>
        /// <param name="padding">The block padding mode.</param>
        /// <returns>The number of plaintext bytes written.</returns>
        public static int Decrypt(
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> iv,
            Span<byte> destination,
            PaddingMode padding = PaddingMode.PKCS7)
        {
            using var aes = Create(key, iv);
            if (!aes.TryDecryptCbc(ciphertext, iv, destination, out var bytesWritten, padding))
            {
                throw new ArgumentException("The destination is too small.", nameof(destination));
            }

            return bytesWritten;
        }

        /// <summary>
        /// Encrypts <paramref name="plaintext"/> using AES-CBC and returns a new buffer.
        /// </summary>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="key">The 16-, 24-, or 32-byte AES key.</param>
        /// <param name="iv">The 16-byte CBC initialization vector.</param>
        /// <param name="padding">The block padding mode.</param>
        /// <returns>A new ciphertext buffer.</returns>
        public static byte[] Encrypt(
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> iv,
            PaddingMode padding = PaddingMode.PKCS7)
        {
            using var aes = Create(key, iv);
            return aes.EncryptCbc(plaintext, iv, padding);
        }

        /// <summary>
        /// Decrypts <paramref name="ciphertext"/> using AES-CBC and returns a new buffer.
        /// </summary>
        /// <param name="ciphertext">The ciphertext to decrypt.</param>
        /// <param name="key">The 16-, 24-, or 32-byte AES key.</param>
        /// <param name="iv">The 16-byte CBC initialization vector.</param>
        /// <param name="padding">The block padding mode.</param>
        /// <returns>A new plaintext buffer.</returns>
        public static byte[] Decrypt(
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> iv,
            PaddingMode padding = PaddingMode.PKCS7)
        {
            using var aes = Create(key, iv);
            return aes.DecryptCbc(ciphertext, iv, padding);
        }

        private static Aes Create(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
        {
            if (key.Length is not 16 and not 24 and not 32)
            {
                throw new ArgumentException("AES keys must contain 16, 24, or 32 bytes.", nameof(key));
            }

            if (iv.Length != 16)
            {
                throw new ArgumentException("AES-CBC requires a 16-byte IV.", nameof(iv));
            }

            var keyCopy = key.ToArray();

            try
            {
                var aes = Aes.Create();
                aes.Key = keyCopy;
                return aes;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyCopy);
            }
        }
    }
}
