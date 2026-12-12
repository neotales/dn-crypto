using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.KeePass
{

    /// <summary>
    /// The two AES operations the KDBX outer layer performs: the KDBX AES-KDF
    /// transform, and AES-CBC with PKCS#7 over the payload.
    /// </summary>
    /// <remarks>
    /// The KDF here is KDBX's own: it is not AES-KDF as RFC 8018 defines it, and it
    /// is not a standard. It is a repeated ECB encryption of a 32-byte block,
    /// followed by SHA-256, and a database that chose it chose exactly that.
    /// </remarks>
    public static class KdbxAes
    {
        /// <summary>
        /// Runs the KDBX AES-KDF transform over a composite key.
        /// </summary>
        /// <param name="compositeKey">
        /// The 32-byte composite key assembled from the password and any key file.
        /// </param>
        /// <param name="seed">The 32-byte transform seed from the file header.</param>
        /// <param name="rounds">
        /// The number of AES-ECB encryptions to apply. Zero is accepted and returns
        /// the SHA-256 of the composite key, which is what a file that declares no
        /// work factor amounts to.
        /// </param>
        /// <returns>
        /// The 32-byte transformed key, which is a new array the caller is
        /// responsible for clearing.
        /// </returns>
        /// <exception cref="ArgumentException">
        /// <paramref name="compositeKey"/> or <paramref name="seed"/> is not exactly
        /// 32 bytes.
        /// </exception>
        public static byte[] TransformKey(ReadOnlySpan<byte> compositeKey, ReadOnlySpan<byte> seed, ulong rounds)
        {
            if (compositeKey.Length != 32 || seed.Length != 32)
            {
                throw new ArgumentException("AES-KDF keys and seeds must contain 32 bytes.");
            }

            var transformed = compositeKey.ToArray();
            var keyMaterial = seed.ToArray();
            using var aes = Aes.Create();
            try
            {
                aes.Key = keyMaterial;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                using var encryptor = aes.CreateEncryptor();
                for (ulong round = 0; round < rounds; round++)
                {
                    encryptor.TransformBlock(transformed, 0, transformed.Length, transformed, 0);
                }

                return SHA256.HashData(transformed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyMaterial);
                CryptographicOperations.ZeroMemory(transformed);
            }
        }

        /// <summary>
        /// Encrypts with AES-CBC and PKCS#7, which is what the KDBX outer layer
        /// applies to the payload when the header names the AES cipher.
        /// </summary>
        /// <param name="plaintext">The bytes to encrypt. Its length is rounded up to the block size.</param>
        /// <param name="key">The 32-byte composite cipher key.</param>
        /// <param name="iv">The 16-byte initialisation vector from the header.</param>
        /// <returns>The ciphertext, as a new array the caller is responsible for clearing.</returns>
        public static byte[] EncryptCbc(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
        {
            return AesCbc.Encrypt(plaintext, key, iv);
        }

        /// <summary>
        /// Decrypts AES-CBC and PKCS#7.
        /// </summary>
        /// <param name="ciphertext">The bytes to decrypt, including the PKCS#7 padding.</param>
        /// <param name="key">The 32-byte composite cipher key.</param>
        /// <param name="iv">The 16-byte initialisation vector from the header.</param>
        /// <returns>
        /// The plaintext, as a new array the caller is responsible for clearing.
        /// </returns>
        public static byte[] DecryptCbc(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
        {
            return AesCbc.Decrypt(ciphertext, key, iv);
        }
    }
}
