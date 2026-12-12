using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>Provides a common BCL-backed authenticated-encryption API.</summary>
    public static class AeadCipher
    {
        /// <summary>Gets the authentication tag size used by supported algorithms.</summary>
        public const int TagSizeInBytes = 16;

        /// <summary>Encrypts plaintext and appends its authentication tag.</summary>
        /// <param name="algorithm">The authenticated encryption algorithm to use.</param>
        /// <param name="key">The encryption key, of the length the algorithm requires.</param>
        /// <param name="nonce">The nonce. It must never repeat under the same key.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt. It must be supplied unchanged to decrypt.</param>
        /// <returns>A new array of the ciphertext followed by the 16 byte authentication tag.</returns>
        public static byte[] Encrypt(
            AeadAlgorithm algorithm,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> associatedData)
        {
            var encrypted = new byte[plaintext.Length + TagSizeInBytes];
            Encrypt(
                algorithm,
                key,
                nonce,
                plaintext,
                associatedData,
                encrypted.AsSpan(0, plaintext.Length),
                encrypted.AsSpan(plaintext.Length));
            return encrypted;
        }

        /// <summary>Encrypts plaintext into caller-provided ciphertext and tag buffers.</summary>
        /// <param name="algorithm">The authenticated encryption algorithm to use.</param>
        /// <param name="key">The encryption key, of the length the algorithm requires.</param>
        /// <param name="nonce">The nonce. It must never repeat under the same key.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt. It must be supplied unchanged to decrypt.</param>
        /// <param name="ciphertext">A span the same length as <paramref name="plaintext"/> to write the ciphertext into.</param>
        /// <param name="tag">A span of exactly 16 bytes to write the authentication tag into.</param>
        public static void Encrypt(
            AeadAlgorithm algorithm,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> associatedData,
            Span<byte> ciphertext,
            Span<byte> tag)
        {
            if (ciphertext.Length != plaintext.Length || tag.Length != TagSizeInBytes)
            {
                throw new ArgumentException("The ciphertext or tag buffer has an invalid length.");
            }

            switch (algorithm)
            {
                case AeadAlgorithm.AesGcm:
                    using (var aead = new AesGcm(key, TagSizeInBytes))
                    {
                        aead.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
                    }

                    break;
                case AeadAlgorithm.ChaCha20Poly1305:
                    using (var aead = new ChaCha20Poly1305(key))
                    {
                        aead.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
                    }

                    break;
                case AeadAlgorithm.XChaCha20Poly1305:
                    EncryptXChaCha20Poly1305(key, nonce, plaintext, associatedData, ciphertext, tag);

                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
        }

        /// <summary>Authenticates and decrypts a ciphertext with an appended tag.</summary>
        /// <param name="algorithm">The authenticated encryption algorithm to use.</param>
        /// <param name="key">The encryption key, of the length the algorithm requires.</param>
        /// <param name="nonce">The nonce. It must never repeat under the same key.</param>
        /// <param name="ciphertext">The ciphertext, with the authentication tag appended.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt. It must be supplied unchanged to decrypt.</param>
        /// <param name="plaintext">Receives the plaintext on success, and an empty array on failure.</param>
        /// <returns><see langword="true"/> when the tag verified and the plaintext was written; <see langword="false"/> otherwise, including when the tag did not verify.</returns>
        public static bool TryDecrypt(
            AeadAlgorithm algorithm,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> associatedData,
            out byte[] plaintext)
        {
            plaintext = [];
            if (ciphertext.Length < TagSizeInBytes)
            {
                return false;
            }

            var output = new byte[ciphertext.Length - TagSizeInBytes];
            if (TryDecrypt(algorithm, key, nonce, ciphertext, associatedData, output))
            {
                plaintext = output;
                return true;
            }

            CryptographicOperations.ZeroMemory(output);
            return false;
        }

        /// <summary>Authenticates and decrypts a ciphertext into a caller-provided buffer.</summary>
        /// <param name="algorithm">The authenticated encryption algorithm to use.</param>
        /// <param name="key">The encryption key, of the length the algorithm requires.</param>
        /// <param name="nonce">The nonce. It must never repeat under the same key.</param>
        /// <param name="ciphertext">The ciphertext, with the authentication tag appended.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt. It must be supplied unchanged to decrypt.</param>
        /// <param name="plaintext">A span the same length as <paramref name="ciphertext"/> minus the tag, to write the plaintext into.</param>
        /// <returns><see langword="true"/> when the tag verified; <see langword="false"/> otherwise.</returns>
        public static bool TryDecrypt(
            AeadAlgorithm algorithm,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> associatedData,
            Span<byte> plaintext)
        {
            if (ciphertext.Length < TagSizeInBytes ||
                plaintext.Length != ciphertext.Length - TagSizeInBytes)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return false;
            }

            try
            {
                Decrypt(
                    algorithm,
                    key,
                    nonce,
                    ciphertext[..^TagSizeInBytes],
                    ciphertext[^TagSizeInBytes..],
                    associatedData,
                    plaintext);
                return true;
            }
            catch (CryptographicException)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return false;
            }
        }

        private static void Decrypt(
            AeadAlgorithm algorithm,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> associatedData,
            Span<byte> plaintext)
        {
            switch (algorithm)
            {
                case AeadAlgorithm.AesGcm:
                    using (var aead = new AesGcm(key, TagSizeInBytes))
                    {
                        aead.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
                    }

                    break;
                case AeadAlgorithm.ChaCha20Poly1305:
                    using (var aead = new ChaCha20Poly1305(key))
                    {
                        aead.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
                    }

                    break;
                case AeadAlgorithm.XChaCha20Poly1305:
                    DecryptXChaCha20Poly1305(key, nonce, ciphertext, tag, associatedData, plaintext);

                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
        }

        private static void EncryptXChaCha20Poly1305(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> associatedData,
            Span<byte> ciphertext,
            Span<byte> tag)
        {
            Span<byte> subkey = stackalloc byte[32];
            Span<byte> derivedNonce = stackalloc byte[12];
            try
            {
                DeriveXChaCha20Parameters(key, nonce, subkey, derivedNonce);
                using var aead = new ChaCha20Poly1305(subkey);
                aead.Encrypt(derivedNonce, plaintext, ciphertext, tag, associatedData);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(subkey);
                CryptographicOperations.ZeroMemory(derivedNonce);
            }
        }

        private static void DecryptXChaCha20Poly1305(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> tag,
            ReadOnlySpan<byte> associatedData,
            Span<byte> plaintext)
        {
            Span<byte> subkey = stackalloc byte[32];
            Span<byte> derivedNonce = stackalloc byte[12];
            try
            {
                DeriveXChaCha20Parameters(key, nonce, subkey, derivedNonce);
                using var aead = new ChaCha20Poly1305(subkey);
                aead.Decrypt(derivedNonce, ciphertext, tag, plaintext, associatedData);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(subkey);
                CryptographicOperations.ZeroMemory(derivedNonce);
            }
        }

        private static void DeriveXChaCha20Parameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, Span<byte> subkey, Span<byte> derivedNonce)
        {
            if (nonce.Length != 24)
            {
                throw new ArgumentException("The XChaCha20-Poly1305 nonce must be 24 bytes.", nameof(nonce));
            }

            HChaCha20.DeriveSubkey(key, nonce[..16], subkey);
            derivedNonce.Clear();
            nonce[16..].CopyTo(derivedNonce[4..]);
        }
    }
}
