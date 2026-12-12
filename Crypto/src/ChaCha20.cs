using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

// ReSharper disable MemberCanBePrivate.Global
// ReSharper disable UnusedAutoPropertyAccessor.Global
namespace Neotales.Crypto
{
    /// <summary>
    /// ChaCha20 as a <see cref="SymmetricAlgorithm"/>, so the platform's transform
    /// pipeline, <see cref="ICryptoTransform"/> and streaming types can drive it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The class is a bare stream cipher: it XORs the keystream and nothing else.
    /// There is no authentication, so a caller encrypting new data should use
    /// <see cref="AeadCipher"/> with <see cref="AeadAlgorithm.ChaCha20Poly1305"/>
    /// instead. This type is here for the formats that specify ChaCha20 on its own,
    /// and for a caller that supplies its own authentication.
    /// </para>
    /// <para>
    /// The IV is the 12 byte nonce of RFC 8439. It is also the place the block
    /// counter lives: <see cref="Counter"/> starts the keystream at a non zero block,
    /// which a format that partitions a message across several ChaCha20 streams needs.
    /// </para>
    /// <para>
    /// <b>Compatibility:</b> releases before the keystream-index fix restarted the
    /// keystream at the start of the current 64 byte block on every
    /// <c>TransformBlock</c> call. A message transformed in more than one call where
    /// any call ended mid-block therefore used repeated keystream and produced
    /// different output from this release. A single call for the whole message, or a
    /// call sequence whose lengths keep the stream on a 64 byte boundary, is
    /// unchanged. To read existing ciphertext, reproduce the original call boundaries
    /// and apply the old per-call reset; the boundaries are required because the old
    /// output cannot be recovered from the ciphertext alone. This type does not
    /// restore the unsafe reuse for new encryption. Re-encrypt new data with a fresh
    /// nonce.
    /// </para>
    /// <para>
    /// A transform whose block counter cannot satisfy a request throws
    /// <see cref="CryptographicException"/> before it writes to the destination.
    /// </para>
    /// </remarks>
    public sealed class ChaCha20 : SymmetricAlgorithm
    {
        private static readonly KeySizes[] chaChaLegalBlockSizes = [new KeySizes(64, 64, 0)];
        private static readonly KeySizes[] chaChaLegalKeySizes = [new KeySizes(128, 256, 128)];
        private readonly Csrng rng;
        private ChaChaRound rounds = ChaChaRound.Twenty;

        /// <summary>
        ///  Initializes a new instance of the <see cref="ChaCha20"/> class.
        /// </summary>
        public ChaCha20()
        {
#if NETSTANDARD2_0 || NETFRAMEWORK
            this.LegalBlockSizesValue = chaChaLegalBlockSizes;
            this.LegalKeySizesValue = chaChaLegalKeySizes;
#endif
            this.BlockSize = 64;
            this.KeySize = 256;
            this.rng = new Csrng();
        }

        /// <summary>
        /// Gets the block sizes, in bits, that are supported by the symmetric algorithm.
        /// </summary>
        public override KeySizes[] LegalBlockSizes
        {
            get
            {
                return chaChaLegalBlockSizes;
            }
        }

        /// <summary>
        /// Gets the key sizes, in bits, that are supported by the symmetric algorithm.
        /// </summary>
        public override KeySizes[] LegalKeySizes
        {
            get
            {
                return chaChaLegalKeySizes;
            }
        }

        /// <summary>
        /// Gets or sets a value indicating whether the keystream is applied without the
        /// final XOR.
        /// </summary>
        /// <remarks>
        /// With the XOR skipped the transform writes the raw keystream, which is how
        /// <see cref="ChaCha20Csrng"/> and a keystream generator turn the cipher into a
        /// random source. Applying and skipping the XOR are both involutions on the same
        /// keystream, so a value encrypted with the XOR skipped is decrypted with it
        /// skipped again.
        /// </remarks>
        public bool SkipXor
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the first block counter the keystream starts at.
        /// </summary>
        /// <remarks>
        /// Defaults to zero. A caller that uses one key for several nonces must not
        /// reuse a counter under the same nonce; the keystream repeats from the counter
        /// onwards once it wraps at 2^32 blocks, and a repeat under the same nonce
        /// reveals the XOR of the two plaintexts.
        /// </remarks>
        public int Counter
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the number of rounds the permutation runs.
        /// </summary>
        /// <remarks>
        /// Defaults to <see cref="ChaChaRound.Twenty"/>, the only value that is a defined
        /// algorithm. The reduced round values are for analysis and benchmarking, and
        /// using one produces keystream that any ChaCha20 implementation will not
        /// reproduce. A value outside the <see cref="ChaChaRound"/> members is rejected
        /// rather than running a permutation with an undefined round count.
        /// </remarks>
        public ChaChaRound Rounds
        {
            get
            {
                return this.rounds;
            }

            set
            {
                ChaCha20Transform.ValidateRounds((int)value);
                this.rounds = value;
            }
        }

#pragma warning disable CS0109

        /// <summary>
        /// Creates a new instance of <see cref="Neotales.Crypto.ChaCha20" /> class.
        /// </summary>
        /// <returns>A new instance of <see cref="ChaCha20"/>.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var chacha = ChaCha20.Create();
        /// chacha.Key = new byte[32];
        /// chacha.GenerateIV();
        /// </code>
        /// </example>
        /// </remarks>
        public static new ChaCha20 Create()
        {
            return new ChaCha20();
        }
#pragma warning restore CS0109

        /// <summary>
        /// Creates a symmetric decryptor object with the <paramref name="rgbKey"/> and initialization vector <paramref name="rgbIV"/>.
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">The initialization vector to use for the symmetric algorithm.</param>
        /// <returns>A symmetric decryptor object.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var chacha = ChaCha20.Create();
        /// var key = new byte[32];
        /// var iv = new byte[12];
        /// using var decryptor = chacha.CreateDecryptor(key, iv);
        /// </code>
        /// </example>
        /// </remarks>
        public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV)
        {
            if (rgbIV is null)
            {
                this.GenerateIV();
                rgbIV = this.IV;
            }

            return new ChaCha20Transform(rgbKey, rgbIV, this.Rounds, this.SkipXor, this.Counter);
        }

        /// <summary>
        /// Creates a symmetric encryptor object with the <paramref name="rgbKey"/> and initialization vector <paramref name="rgbIV"/>.
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">The initialization vector to use for the symmetric algorithm.</param>
        /// <returns>A symmetric encryptor object.</returns>
        [SuppressMessage("Major Code Smell", "S4144:Methods should not have identical implementations", Justification = "Both are the same")]
        public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV)
        {
            if (rgbIV is null)
            {
                this.GenerateIV();
                rgbIV = this.IV;
            }

            return new ChaCha20Transform(rgbKey, rgbIV, this.Rounds, this.SkipXor, this.Counter);
        }

        /// <summary>
        /// Replaces the IV with a fresh random 12 byte nonce.
        /// </summary>
        public override void GenerateIV()
        {
            this.IV = GetRandomBytes(this.rng, this.BlockSize / 8);
        }

        /// <summary>
        /// Replaces the key with a fresh random 32 bytes.
        /// </summary>
        public override void GenerateKey()
        {
            this.Key = GetRandomBytes(this.rng, this.KeySize / 8);
        }

        private static byte[] GetRandomBytes(Csrng rng, int byteCount)
        {
            return rng.NextBytes(byteCount);
        }
    }
}
