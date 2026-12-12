namespace Neotales.Age
{

    /// <summary>
    /// Represents a P-256 or ML-KEM-768 and P-256 tagged age recipient.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var recipient = TagAgeRecipient.Parse("age1tag1...");
    /// Console.WriteLine(recipient.Kind);
    /// </code>
    /// </example>
    /// </remarks>
    public class TagAgeRecipient : AgeRecipient, IAgeRecipientWithLabels
    {
        private const string ClassicPublicKeyHrp = "age1tag";
        private const string HybridPublicKeyHrp = "age1tagpq";

        private static readonly IReadOnlyList<string> classicLabels =
            [];

        private static readonly IReadOnlyList<string> postQuantumLabels =
            Array.AsReadOnly(["postquantum"]);

        private readonly byte[] publicKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="TagAgeRecipient"/> class.
        /// Initializes a recipient from a raw tagged public key.
        /// </summary>
        /// <param name="publicKey">
        /// A 33-byte compressed P-256 key or a 1,249-byte ML-KEM-768 and P-256 key.
        /// </param>
        /// <exception cref="ArgumentException">The key has an invalid length.</exception>
        /// <exception cref="FormatException">The key is not a valid tagged public key.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support the hybrid key algorithms.
        /// </exception>
        public TagAgeRecipient(ReadOnlySpan<byte> publicKey)
            : this(publicKey, publicKey.Length == HpkeXWing.MlKemP256PublicKeyLength)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="TagAgeRecipient"/> class.
        /// Initializes a recipient from an age tagged public key.
        /// </summary>
        /// <param name="publicKey">
        /// The Bech32-encoded <c>age1tag1</c> or <c>age1tagpq1</c> public key.
        /// </param>
        /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support the hybrid key algorithms.
        /// </exception>
        public TagAgeRecipient(string publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            var (hrp, bytes) = Bech32.Decode(publicKey);
            var hybrid = string.Equals(hrp, HybridPublicKeyHrp, StringComparison.Ordinal);
            if ((!hybrid && !string.Equals(hrp, ClassicPublicKeyHrp, StringComparison.Ordinal)) ||
                (hybrid && bytes.Length != HpkeXWing.MlKemP256PublicKeyLength) ||
                (!hybrid && bytes.Length != HpkeXWing.P256CompressedPublicKeyLength))
            {
                throw new FormatException("The age tagged public key is invalid.");
            }

            ValidatePublicKey(bytes, hybrid);
            this.publicKey = bytes;
            this.Hybrid = hybrid;
        }

        /// <summary>
        /// Gets the recipient kind.
        /// </summary>
        /// <value>The <c>p256tag</c> or <c>mlkem768p256tag</c> kind.</value>
        public override string Kind => this.Hybrid
            ? HpkeXWing.MlKemP256TagStanzaType
            : HpkeXWing.P256TagStanzaType;

        /// <summary>
        /// Gets the canonical Bech32 public key.
        /// </summary>
        /// <value>The <c>age1tag1</c> or <c>age1tagpq1</c> public key.</value>
        public string PublicKey => Bech32.Encode(
            this.Hybrid ? HybridPublicKeyHrp : ClassicPublicKeyHrp,
            this.publicKey);

        /// <summary>
        /// Gets the labels associated with this recipient.
        /// </summary>
        /// <value>The <c>postquantum</c> label for a hybrid recipient; otherwise empty.</value>
        /// <remarks>
        /// Encryption compares this label with the labels returned by every other
        /// recipient. A hybrid tag recipient therefore cannot be mixed with a classic
        /// recipient.
        /// </remarks>
        public override IReadOnlyList<string> Labels => this.Hybrid
            ? postQuantumLabels
            : classicLabels;

        /// <summary>
        /// Gets a value indicating whether this recipient is post-quantum.
        /// </summary>
        /// <value><see langword="true"/> for a hybrid recipient.</value>
        public bool PostQuantum => this.Hybrid;

        /// <summary>
        /// Gets a value indicating whether this is a hybrid recipient.
        /// </summary>
        /// <value><see langword="true"/> for a hybrid recipient.</value>
        public bool Hybrid
        {
            get;
        }

        /// <summary>
        /// Creates a recipient from an age tagged public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded tagged public key.</param>
        /// <returns>The parsed tagged recipient.</returns>
        public static new TagAgeRecipient FromPublicKey(string publicKey)
        {
            var (hrp, _) = Bech32.Decode(publicKey);
            return hrp switch
            {
                ClassicPublicKeyHrp => new P256TagAgeRecipient(publicKey),
                HybridPublicKeyHrp => new MlKem768P256TagAgeRecipient(publicKey),
                _ => throw new FormatException("The age tagged public key is invalid."),
            };
        }

        /// <summary>
        /// Parses an age tagged public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded tagged public key.</param>
        /// <returns>The parsed tagged recipient.</returns>
        public static TagAgeRecipient Parse(string publicKey)
        {
            return FromPublicKey(publicKey);
        }

        /// <summary>
        /// Computes the four-byte tag for an encapsulated key.
        /// </summary>
        /// <param name="encapsulatedKey">The tagged recipient encapsulated key.</param>
        /// <returns>The four-byte age tag.</returns>
        public byte[] Tag(ReadOnlySpan<byte> encapsulatedKey)
        {
            if (this.Hybrid)
            {
                return HpkeXWing.ComputeMlKem768P256Tag(encapsulatedKey, this.publicKey);
            }

            return HpkeXWing.ComputeP256Tag(encapsulatedKey, this.publicKey);
        }

        /// <summary>
        /// Returns the canonical Bech32 public key.
        /// </summary>
        /// <returns>The tagged public key.</returns>
        public override string ToString()
        {
            return this.PublicKey;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="TagAgeRecipient"/> class.
        /// Initializes a recipient for a specific tagged key format.
        /// </summary>
        /// <param name="publicKey">The raw tagged public key.</param>
        /// <param name="hybrid">Whether the key is an ML-KEM-768 and P-256 key.</param>
        protected TagAgeRecipient(ReadOnlySpan<byte> publicKey, bool hybrid)
        {
            ValidatePublicKey(publicKey, hybrid);
            this.publicKey = publicKey.ToArray();
            this.Hybrid = hybrid;
        }

        /// <summary>
        /// Wraps a file key and returns the recipient labels.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <param name="labels">The recipient labels.</param>
        /// <returns>The recipient stanza.</returns>
        public IReadOnlyList<Stanza> WrapWithLabels(
            byte[] fileKey,
            out IReadOnlyList<string> labels)
        {
            labels = this.Labels;
            return this.Wrap(fileKey);
        }

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            if (this.Hybrid)
            {
                return [HpkeXWing.WrapMlKem768P256TagFileKey(this.publicKey, fileKey)];
            }

            return [HpkeXWing.WrapP256TagFileKey(this.publicKey, fileKey)];
        }

        private static void ValidatePublicKey(
            ReadOnlySpan<byte> publicKey,
            bool hybrid)
        {
            if (hybrid)
            {
                if (publicKey.Length != HpkeXWing.MlKemP256PublicKeyLength)
                {
                    throw new ArgumentException(
                        "The age ML-KEM-768 P-256 tag public key must contain 1,249 bytes.",
                        nameof(publicKey));
                }

                HpkeXWing.ValidateMlKemP256PublicKey(publicKey);
                return;
            }

            if (publicKey.Length != HpkeXWing.P256CompressedPublicKeyLength)
            {
                throw new ArgumentException(
                    "The age P-256 tag public key must contain 33 bytes.",
                    nameof(publicKey));
            }

            HpkeXWing.ValidateP256PublicKey(publicKey);
        }
    }
}
