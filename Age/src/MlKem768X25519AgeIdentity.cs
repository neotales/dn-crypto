using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// Represents an age identity that uses the ML-KEM-768 and X25519 hybrid
    /// post-quantum key encapsulation mechanism.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var identity = MlKem768X25519AgeIdentity.Generate();
    /// var recipient = identity.Recipient();
    /// Console.WriteLine(identity.PrivateKey.StartsWith(
    ///     "AGE-SECRET-KEY-PQ-1",
    ///     StringComparison.Ordinal));
    /// Console.WriteLine(recipient.PublicKey.StartsWith("age1pq1", StringComparison.Ordinal));
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class MlKem768X25519AgeIdentity : AgeIdentity
    {
        private readonly byte[] seed;
        private readonly byte[] x25519PrivateKey;
        private readonly byte[] publicKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768X25519AgeIdentity"/> class.
        /// Initializes an identity from a 32-byte X-Wing seed.
        /// </summary>
        /// <param name="seed">The 32-byte X-Wing seed.</param>
        /// <exception cref="ArgumentException">The seed has an invalid length.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768X25519AgeIdentity(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != HpkeXWing.SeedLength)
            {
                throw new ArgumentException("The X-Wing seed must contain 32 bytes.", nameof(seed));
            }

            HpkeXWing.EnsureSupported();
            this.seed = seed.ToArray();
            this.publicKey = HpkeXWing.CreatePublicKey(
                this.seed,
                out this.x25519PrivateKey);
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768X25519AgeIdentity"/> class.
        /// Initializes an identity from an age <c>AGE-SECRET-KEY-PQ-1</c> key.
        /// </summary>
        /// <param name="privateKey">The Bech32-encoded hybrid identity.</param>
        /// <exception cref="ArgumentNullException"><paramref name="privateKey"/> is null.</exception>
        /// <exception cref="FormatException">The identity is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768X25519AgeIdentity(string privateKey)
            : this(DecodePrivateKey(privateKey))
        {
        }

        /// <summary>
        /// Gets the identity kind.
        /// </summary>
        /// <value>The hybrid identity kind.</value>
        public override string Kind => HpkeXWing.StanzaType;

        /// <summary>
        /// Gets the canonical Bech32 private key.
        /// </summary>
        /// <value>The <c>AGE-SECRET-KEY-PQ-1</c> private key.</value>
        public string PrivateKey => Bech32
            .Encode("AGE-SECRET-KEY-PQ-", this.seed)
            .ToUpperInvariant();

        /// <summary>
        /// Gets the canonical Bech32 public key for this identity.
        /// </summary>
        /// <value>The <c>age1pq1</c> public key.</value>
        public string PublicKey => Bech32.Encode("age1pq", this.publicKey);

        /// <summary>
        /// Generates a new hybrid identity.
        /// </summary>
        /// <returns>A generated post-quantum identity.</returns>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public static MlKem768X25519AgeIdentity Generate()
        {
            var seed = RandomNumberGenerator.GetBytes(HpkeXWing.SeedLength);
            try
            {
                return new MlKem768X25519AgeIdentity(seed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }

        /// <summary>
        /// Creates a new hybrid identity.
        /// </summary>
        /// <returns>A generated post-quantum identity.</returns>
        public static MlKem768X25519AgeIdentity Create()
        {
            return Generate();
        }

        /// <summary>
        /// Creates an identity from an age <c>AGE-SECRET-KEY-PQ-1</c> key.
        /// </summary>
        /// <param name="privateKey">The Bech32-encoded hybrid identity.</param>
        /// <returns>The parsed hybrid identity.</returns>
        public static new MlKem768X25519AgeIdentity FromPrivateKey(string privateKey)
        {
            return new MlKem768X25519AgeIdentity(privateKey);
        }

        /// <summary>
        /// Parses an age <c>AGE-SECRET-KEY-PQ-1</c> key.
        /// </summary>
        /// <param name="privateKey">The Bech32-encoded hybrid identity.</param>
        /// <returns>The parsed hybrid identity.</returns>
        public static MlKem768X25519AgeIdentity Parse(string privateKey)
        {
            return FromPrivateKey(privateKey);
        }

        /// <summary>
        /// Creates the recipient corresponding to this identity.
        /// </summary>
        /// <returns>The corresponding hybrid recipient.</returns>
        public MlKem768X25519AgeRecipient Recipient()
        {
            return new MlKem768X25519AgeRecipient(this.publicKey);
        }

        /// <summary>
        /// Gets the recipient corresponding to this identity.
        /// </summary>
        /// <value>The corresponding hybrid recipient.</value>
        public MlKem768X25519AgeRecipient PublicRecipient => this.Recipient();

        /// <summary>
        /// Returns a description of the identity that does not include the private
        /// key. Use <see cref="PrivateKey"/> when the key itself is needed.
        /// </summary>
        /// <returns>The public key and the identity kind.</returns>
        public override string ToString()
        {
            return $"{this.Kind} {this.PublicKey}";
        }

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            foreach (var stanza in stanzas)
            {
                if (!string.Equals(stanza.Type, HpkeXWing.StanzaType, StringComparison.Ordinal))
                {
                    continue;
                }

                if (stanza.Args.Length != 1)
                {
                    throw new AgeException("The mlkem768x25519 recipient has invalid arguments.");
                }

                byte[] encapsulatedKey;
                try
                {
                    encapsulatedKey = AgeBase64.Decode(stanza.Args[0]);
                }
                catch (FormatException ex)
                {
                    throw new AgeException("The mlkem768x25519 recipient has invalid arguments.", ex);
                }

                try
                {
                    var fileKey = HpkeXWing.OpenFileKey(
                        this.seed,
                        this.x25519PrivateKey,
                        this.publicKey,
                        encapsulatedKey,
                        stanza.Body);
                    if (fileKey is not null)
                    {
                        return fileKey;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encapsulatedKey);
                }
            }

            return null;
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            CryptographicOperations.ZeroMemory(this.seed);
            CryptographicOperations.ZeroMemory(this.x25519PrivateKey);
            base.Dispose(disposing);
        }

        private static byte[] DecodePrivateKey(string privateKey)
        {
            ArgumentNullException.ThrowIfNull(privateKey);
            if (privateKey.Length > AgeIdentity.MaximumSecretBytes)
            {
                throw new ArgumentException(
                    "The age ML-KEM-768 X25519 private key is too large.",
                    nameof(privateKey));
            }

            var (hrp, bytes) = Bech32.Decode(privateKey);
            if (!string.Equals(hrp, "age-secret-key-pq-", StringComparison.Ordinal) ||
                bytes.Length != HpkeXWing.SeedLength)
            {
                throw new FormatException("The age ML-KEM-768 X25519 private key is invalid.");
            }

            return bytes;
        }
    }
}
