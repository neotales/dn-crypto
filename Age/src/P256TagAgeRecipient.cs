namespace Neotales.Age
{

    /// <summary>
    /// Represents a P-256 tagged age recipient.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var recipient = P256TagAgeRecipient.Parse("age1tag1...");
    /// Console.WriteLine(recipient.Kind);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class P256TagAgeRecipient : TagAgeRecipient
    {
        private const string PublicKeyHrp = "age1tag";

        /// <summary>
        /// Initializes a new instance of the <see cref="P256TagAgeRecipient"/> class.
        /// Initializes a recipient from a compressed P-256 public key.
        /// </summary>
        /// <param name="publicKey">The 33-byte compressed P-256 public key.</param>
        /// <exception cref="ArgumentException">The key has an invalid length.</exception>
        /// <exception cref="FormatException">The key is not a valid P-256 public key.</exception>
        public P256TagAgeRecipient(ReadOnlySpan<byte> publicKey)
            : base(publicKey, hybrid: false)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="P256TagAgeRecipient"/> class.
        /// Initializes a recipient from an age <c>age1tag1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded P-256 tag public key.</param>
        /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        public P256TagAgeRecipient(string publicKey)
            : base(DecodePublicKey(publicKey), hybrid: false)
        {
        }

        /// <summary>
        /// Creates a recipient from an age <c>age1tag1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded P-256 tag public key.</param>
        /// <returns>The parsed P-256 tag recipient.</returns>
        public static new P256TagAgeRecipient FromPublicKey(string publicKey)
        {
            return new P256TagAgeRecipient(publicKey);
        }

        /// <summary>
        /// Parses an age <c>age1tag1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded P-256 tag public key.</param>
        /// <returns>The parsed P-256 tag recipient.</returns>
        public static new P256TagAgeRecipient Parse(string publicKey)
        {
            return FromPublicKey(publicKey);
        }

        private static byte[] DecodePublicKey(string publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            var (hrp, bytes) = Bech32.Decode(publicKey);
            if (!string.Equals(hrp, PublicKeyHrp, StringComparison.Ordinal) ||
                bytes.Length != HpkeXWing.P256CompressedPublicKeyLength)
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            return bytes;
        }
    }
}
