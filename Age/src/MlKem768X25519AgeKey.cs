namespace Neotales.Age
{

    /// <summary>
    /// Represents a generated ML-KEM-768 and X25519 hybrid age key pair.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var key = MlKem768X25519AgeKey.Create();
    /// Console.WriteLine(key.PublicKey.StartsWith("age1pq1", StringComparison.Ordinal));
    /// Console.WriteLine(key.PrivateKey.StartsWith("AGE-SECRET-KEY-PQ-1", StringComparison.Ordinal));
    /// </code>
    /// </example>
    /// </remarks>
    public sealed record MlKem768X25519AgeKey
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="MlKem768X25519AgeKey"/> class.
        /// Initializes a key pair from its Bech32 encodings.
        /// </summary>
        /// <param name="publicKey">The age <c>age1pq1</c> public key.</param>
        /// <param name="privateKey">The age <c>AGE-SECRET-KEY-PQ-1</c> private key.</param>
        public MlKem768X25519AgeKey(string publicKey, string privateKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            ArgumentNullException.ThrowIfNull(privateKey);
            this.PublicKey = publicKey;
            this.PrivateKey = privateKey;
        }

        /// <summary>
        /// Gets the age public key.
        /// </summary>
        /// <value>The <c>age1pq1</c> public key.</value>
        public string PublicKey
        {
            get;
        }

        /// <summary>
        /// Gets the age private key.
        /// </summary>
        /// <value>The <c>AGE-SECRET-KEY-PQ-1</c> private key.</value>
        public string PrivateKey
        {
            get;
        }

        /// <summary>
        /// Returns a description of the key pair that excludes the private key.
        /// </summary>
        /// <returns>The public key and a fixed mask for the private key.</returns>
        /// <remarks>
        /// This is a record, whose compiler-generated formatting would otherwise print
        /// both properties. Use <see cref="PrivateKey"/> when the private key is
        /// genuinely needed.
        /// </remarks>
        public override string ToString()
        {
            return $"{this.GetType().Name} {{ PublicKey = {this.PublicKey}, PrivateKey = *** }}";
        }

        /// <summary>
        /// Creates a new hybrid key pair.
        /// </summary>
        /// <returns>A generated hybrid age key pair.</returns>
        public static MlKem768X25519AgeKey Create()
        {
            using var identity = MlKem768X25519AgeIdentity.Generate();
            return new MlKem768X25519AgeKey(identity.PublicKey, identity.PrivateKey);
        }

        /// <summary>
        /// Creates a recipient from this key pair's public key.
        /// </summary>
        /// <returns>The hybrid recipient.</returns>
        public MlKem768X25519AgeRecipient Recipient()
        {
            return MlKem768X25519AgeRecipient.FromPublicKey(this.PublicKey);
        }

        /// <summary>
        /// Creates an identity from this key pair's private key.
        /// </summary>
        /// <returns>The hybrid identity.</returns>
        public MlKem768X25519AgeIdentity Identity()
        {
            return MlKem768X25519AgeIdentity.FromPrivateKey(this.PrivateKey);
        }
    }
}
