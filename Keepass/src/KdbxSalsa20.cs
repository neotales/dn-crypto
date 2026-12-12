using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX Salsa20 inner random stream.
    /// </summary>
    /// <remarks>
    /// KDBX 3 and KDBX 4 both use Salsa20 for the inner stream, and the nonce is a
    /// fixed constant rather than something read from the file: the inner stream key
    /// is already per-database, and the format fixes the nonce. KDBX 4 replaced this
    /// with ChaCha20, which
    /// <see cref="KdbxInnerRandomStreamId.ChaCha20"/> selects.
    /// <para>
    /// Salsa20 is its own inverse, so <see cref="Transform"/> is used for both
    /// directions, and the block counter is not reset by a call.
    /// </para>
    /// </remarks>
    public sealed class KdbxSalsa20 : IKdbxInnerStream
    {
        private static ReadOnlySpan<byte> Nonce => [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

        private readonly Salsa20StreamCipher cipher;

        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxSalsa20"/> class from
        /// a protected stream key, hashing it with SHA-256 and using the format's
        /// fixed nonce.
        /// </summary>
        /// <param name="protectedStreamKey">
        /// The key from the inner header. It is hashed with SHA-256, so it may be any
        /// non-empty length.
        /// </param>
        /// <exception cref="ArgumentException"><paramref name="protectedStreamKey"/> is empty.</exception>
        public KdbxSalsa20(ReadOnlySpan<byte> protectedStreamKey)
        {
            if (protectedStreamKey.IsEmpty)
            {
                throw new ArgumentException("A protected stream key is required.", nameof(protectedStreamKey));
            }

            var key = SHA256.HashData(protectedStreamKey);

            try
            {
                this.cipher = new Salsa20StreamCipher(key, Nonce);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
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
