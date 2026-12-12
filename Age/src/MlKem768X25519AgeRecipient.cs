namespace Neotales.Age
{

    /// <summary>
    /// Represents an age recipient that uses the ML-KEM-768 and X25519 hybrid
    /// post-quantum key encapsulation mechanism.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var identity = MlKem768X25519AgeIdentity.Generate();
    /// var recipient = identity.Recipient();
    /// Console.WriteLine(recipient.PublicKey.StartsWith("age1pq1", StringComparison.Ordinal));
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class MlKem768X25519AgeRecipient : AgeRecipient, IAgeRecipientWithLabels
    {
        private static readonly IReadOnlyList<string> recipientLabels =
            Array.AsReadOnly(["postquantum"]);

        private readonly byte[] publicKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768X25519AgeRecipient"/> class.
        /// Initializes a recipient from a raw hybrid public key.
        /// </summary>
        /// <param name="publicKey">
        /// The 1,216-byte ML-KEM encapsulation key followed by the X25519 public key.
        /// </param>
        /// <exception cref="ArgumentException">The key has an invalid length.</exception>
        /// <exception cref="FormatException">The key is not a valid ML-KEM-768 key.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768X25519AgeRecipient(ReadOnlySpan<byte> publicKey)
        {
            HpkeXWing.ValidatePublicKey(publicKey);
            this.publicKey = publicKey.ToArray();
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768X25519AgeRecipient"/> class.
        /// Initializes a recipient from an age <c>age1pq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid public key.</param>
        /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768X25519AgeRecipient(string publicKey)
            : this(DecodePublicKey(publicKey))
        {
        }

        /// <summary>
        /// Gets the recipient kind.
        /// </summary>
        /// <value>The hybrid recipient kind.</value>
        public override string Kind => HpkeXWing.StanzaType;

        /// <summary>
        /// Gets the canonical Bech32 public key.
        /// </summary>
        /// <value>The <c>age1pq1</c> public key.</value>
        public string PublicKey => Bech32.Encode("age1pq", this.publicKey);

        /// <summary>
        /// Gets the labels associated with this recipient.
        /// </summary>
        /// <value>The <c>postquantum</c> label.</value>
        /// <remarks>
        /// Encryption compares this label with the labels returned by every other
        /// recipient. It therefore cannot be mixed with a classic recipient.
        /// </remarks>
        public override IReadOnlyList<string> Labels => recipientLabels;

        /// <summary>
        /// Gets a value indicating whether this recipient is post-quantum.
        /// </summary>
        /// <value><see langword="true"/> for this recipient.</value>
        public bool PostQuantum => true;

        /// <summary>
        /// Creates a recipient from an age <c>age1pq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid public key.</param>
        /// <returns>The parsed hybrid recipient.</returns>
        public static new MlKem768X25519AgeRecipient FromPublicKey(string publicKey)
        {
            return new MlKem768X25519AgeRecipient(publicKey);
        }

        /// <summary>
        /// Creates a recipient from an age <c>AGE-SECRET-KEY-PQ-1</c> identity.
        /// </summary>
        /// <param name="privateKey">The Bech32-encoded hybrid identity.</param>
        /// <returns>The corresponding hybrid recipient.</returns>
        public static MlKem768X25519AgeRecipient FromPrivateKey(string privateKey)
        {
            return MlKem768X25519AgeIdentity.FromPrivateKey(privateKey).Recipient();
        }

        /// <summary>
        /// Parses an age <c>age1pq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid public key.</param>
        /// <returns>The parsed hybrid recipient.</returns>
        public static MlKem768X25519AgeRecipient Parse(string publicKey)
        {
            return FromPublicKey(publicKey);
        }

        /// <summary>
        /// Returns the canonical Bech32 public key.
        /// </summary>
        /// <returns>The <c>age1pq1</c> public key.</returns>
        public override string ToString()
        {
            return this.PublicKey;
        }

        /// <summary>
        /// Wraps a file key and returns the post-quantum label.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <param name="labels">The post-quantum label.</param>
        /// <returns>The recipient stanza.</returns>
        public IReadOnlyList<Stanza> WrapWithLabels(
            byte[] fileKey,
            out IReadOnlyList<string> labels)
        {
            labels = recipientLabels;
            return this.Wrap(fileKey);
        }

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            return [HpkeXWing.WrapFileKey(this.publicKey, fileKey)];
        }

        private static byte[] DecodePublicKey(string publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            var (hrp, bytes) = Bech32.Decode(publicKey);
            if (!string.Equals(hrp, "age1pq", StringComparison.Ordinal) ||
                bytes.Length != HpkeXWing.PublicKeyLength)
            {
                throw new FormatException("The age ML-KEM-768 X25519 public key is invalid.");
            }

            return bytes;
        }
    }
}
