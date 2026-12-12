namespace Neotales.Age
{

    /// <summary>
    /// Represents an ML-KEM-768 and P-256 tagged age recipient.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var recipient = MlKem768P256TagAgeRecipient.Parse("age1tagpq1...");
    /// Console.WriteLine(recipient.Labels);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class MlKem768P256TagAgeRecipient : TagAgeRecipient
    {
        private const string PublicKeyHrp = "age1tagpq";

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768P256TagAgeRecipient"/> class.
        /// Initializes a recipient from a raw hybrid public key.
        /// </summary>
        /// <param name="publicKey">
        /// The 1,184-byte ML-KEM encapsulation key followed by the 65-byte P-256
        /// public key.
        /// </param>
        /// <exception cref="ArgumentException">The key has an invalid length.</exception>
        /// <exception cref="FormatException">The key is not a valid hybrid public key.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768P256TagAgeRecipient(ReadOnlySpan<byte> publicKey)
            : base(publicKey, hybrid: true)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768P256TagAgeRecipient"/> class.
        /// Initializes a recipient from an age <c>age1tagpq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid tag public key.</param>
        /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">
        /// The platform does not support ML-KEM-768, SHA3-256, or SHAKE-256.
        /// </exception>
        public MlKem768P256TagAgeRecipient(string publicKey)
            : base(DecodePublicKey(publicKey), hybrid: true)
        {
        }

        /// <summary>
        /// Creates a recipient from an age <c>age1tagpq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid tag public key.</param>
        /// <returns>The parsed ML-KEM-768 P-256 tag recipient.</returns>
        public static new MlKem768P256TagAgeRecipient FromPublicKey(string publicKey)
        {
            return new MlKem768P256TagAgeRecipient(publicKey);
        }

        /// <summary>
        /// Parses an age <c>age1tagpq1</c> public key.
        /// </summary>
        /// <param name="publicKey">The Bech32-encoded hybrid tag public key.</param>
        /// <returns>The parsed ML-KEM-768 P-256 tag recipient.</returns>
        public static new MlKem768P256TagAgeRecipient Parse(string publicKey)
        {
            return FromPublicKey(publicKey);
        }

        private static byte[] DecodePublicKey(string publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            var (hrp, bytes) = Bech32.Decode(publicKey);
            if (!string.Equals(hrp, PublicKeyHrp, StringComparison.Ordinal) ||
                bytes.Length != HpkeXWing.MlKemP256PublicKeyLength)
            {
                throw new FormatException("The age ML-KEM-768 P-256 tag public key is invalid.");
            }

            return bytes;
        }
    }
}
