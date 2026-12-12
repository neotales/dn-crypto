using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX ChaCha20 inner random stream, and the KDBX 4 ChaCha20 outer cipher.
    /// </summary>
    /// <remarks>
    /// The two uses share a type because KDBX runs the same stream cipher in two
    /// places, and the difference is entirely in how the key and nonce are derived.
    /// The inner stream hashes the protected stream key with SHA-512 and splits the
    /// digest: the first 32 bytes are the key and the next 12 are the nonce. The
    /// outer cipher takes a 32-byte key and a 12-byte nonce straight from the header.
    /// <para>
    /// ChaCha20 is its own inverse, so <see cref="Transform"/> is used for both
    /// directions. The counter is not reset by <see cref="Transform"/>, which is what
    /// a stream cipher must do: a caller transforms one buffer in several calls and
    /// the concatenation is the ciphertext.
    /// </para>
    /// </remarks>
    public sealed class KdbxChaCha20 : IKdbxInnerStream
    {
        private readonly ChaCha20StreamCipher cipher;

        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxChaCha20"/> class
        /// from a protected stream key, hashing it with SHA-512 and splitting the
        /// digest into a key and a nonce.
        /// </summary>
        /// <param name="protectedStreamKey">The key from the inner header, which may be any non-empty length.</param>
        /// <exception cref="ArgumentException"><paramref name="protectedStreamKey"/> is empty.</exception>
        public KdbxChaCha20(ReadOnlySpan<byte> protectedStreamKey)
        {
            if (protectedStreamKey.IsEmpty)
            {
                throw new ArgumentException("A protected stream key is required.", nameof(protectedStreamKey));
            }

            var material = SHA512.HashData(protectedStreamKey);

            try
            {
                this.cipher = new ChaCha20StreamCipher(material.AsSpan(0, 32), material.AsSpan(32, 12));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(material);
            }
        }

        private KdbxChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
        {
            this.cipher = new ChaCha20StreamCipher(key, nonce);
        }

        /// <summary>
        /// Creates the KDBX 4 outer cipher from a composite cipher key and the
        /// initialisation vector recorded in the header.
        /// </summary>
        /// <param name="key">The 32-byte composite cipher key.</param>
        /// <param name="nonce">The 12-byte initialisation vector from the header.</param>
        /// <returns>The cipher, which the caller is responsible for disposing.</returns>
        public static KdbxChaCha20 CreateOuter(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
        {
            return new KdbxChaCha20(key, nonce);
        }

        /// <summary>
        /// Transforms bytes in place, advancing the block counter.
        /// </summary>
        /// <param name="data">The bytes to transform. Any length is accepted, including zero.</param>
        public void Transform(Span<byte> data)
        {
            this.cipher.Transform(data);
        }

        /// <summary>
        /// Clears the cipher's key material.
        /// </summary>
        public void Dispose()
        {
            this.cipher.Dispose();
        }
    }
}
