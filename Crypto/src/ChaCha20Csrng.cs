using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// A deterministic random source seeded with a ChaCha20 key and nonce, for a
    /// caller that must reproduce the same byte stream on two machines.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The output is the ChaCha20 keystream with the final XOR skipped, so the bytes
    /// are reproducible and unpredictable to anyone without the key. That makes it a
    /// deterministic test and simulation source and not a cryptographically secure
    /// generator: the key and nonce are the whole of the entropy, and a key reused
    /// with a reused nonce repeats the whole stream.
    /// </para>
    /// <para>
    /// For real randomness use <see cref="Csrng"/>, which draws from the operating
    /// system.
    /// </para>
    /// <para>
    /// <b>Compatibility:</b> releases before the keystream-index fix restarted the
    /// keystream on each <c>GetBytes</c> call that began with a partial 64 byte block.
    /// Output from such a call sequence differs from this release. To recover existing
    /// deterministic output, replay the original sequence of call lengths with the old
    /// behavior; the call boundaries are required. New generators should use a fresh
    /// key and nonce. A call whose length exceeds the remaining block counter throws
    /// <see cref="CryptographicException"/> before modifying the array.
    /// </para>
    /// </remarks>
    public class ChaCha20Csrng : Csrng
    {
        private readonly ChaCha20 algo;

        private readonly ICryptoTransform transform;

        /// <summary>
        /// Initializes a new instance of the <see cref="ChaCha20Csrng"/> class.
        /// </summary>
        /// <param name="key">The 32 byte ChaCha20 key.</param>
        /// <param name="iv">The 12 byte ChaCha20 nonce.</param>
        public ChaCha20Csrng(byte[] key, byte[] iv)
        {
            this.algo = ChaCha20.Create();
            this.algo.SkipXor = true;
            this.algo.Rounds = ChaChaRound.Twenty;

            // The 12 byte RFC 8439 nonce does not fit the 8 byte IV property that
            // SymmetricAlgorithm derives from the 64 bit block size, so pass the key
            // and nonce to the explicit overload instead.
            this.transform = this.algo.CreateEncryptor(key, iv);
        }

        /// <summary>
        /// Fills an array with the next bytes of the keystream.
        /// </summary>
        /// <param name="data">The array to fill, in place.</param>
        /// <remarks>
        /// The keystream is consumed across calls, so two calls produce different bytes.
        /// Filling the same array twice produces the plaintext XORed with two
        /// different keystream positions, and does not repeat.
        /// </remarks>
        public override void GetBytes(byte[] data)
        {
            this.transform.TransformBlock(data, 0, data.Length, data, 0);
        }

        /// <summary>
        /// Releases the transform and the algorithm.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="IDisposable.Dispose"/> rather than
        /// from a finalizer.
        /// </param>
        protected override void Dispose(bool disposing)
        {
            if (!disposing)
                return;

            this.transform.Dispose();
            this.algo.Dispose();
            base.Dispose(disposing);
        }
    }
}
