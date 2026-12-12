using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Represents a recipient that can receive an age encrypted file.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var key = AgeKey.Create();
    /// var recipient = AgeRecipient.FromPublicKey(key.PublicKey);
    /// Console.WriteLine(recipient.Kind);
    /// </code>
    /// </example>
    /// </remarks>
    public abstract class AgeRecipient : IDisposable
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgeRecipient"/> class.
        /// Initializes a recipient implementation.
        /// </summary>
        protected AgeRecipient()
        {
        }

        /// <summary>
        /// Disposes the recipient and clears any secret it holds.
        /// </summary>
        /// <remarks>
        /// A passphrase recipient holds passphrase bytes; it overrides
        /// <see cref="Dispose(bool)"/> and zeroes them. Disposing twice is harmless.
        /// </remarks>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Gets the recipient kind.
        /// </summary>
        /// <value>The recipient kind.</value>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var key = AgeKey.Create();
        /// var recipient = AgeRecipient.FromPublicKey(key.PublicKey);
        /// Console.WriteLine(recipient.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public abstract string Kind
        {
            get;
        }

        /// <summary>
        /// Gets the labels associated with this recipient.
        /// </summary>
        /// <value>The recipient labels, or an empty list when no labels apply.</value>
        public virtual IReadOnlyList<string> Labels => [];

        /// <summary>
        /// Creates a native hybrid, legacy X25519, or plugin recipient from its public encoding.
        /// </summary>
        /// <param name="publicKey">The Bech32 public key.</param>
        /// <returns>The corresponding age recipient.</returns>
        /// <remarks>
        /// X25519-only recipients are legacy; prefer a hybrid key for new data.
        /// <example>
        /// <code lang="csharp">
        /// var key = AgeKey.Create();
        /// var recipient = AgeRecipient.FromPublicKey(key.PublicKey);
        /// Console.WriteLine(recipient.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeRecipient FromPublicKey(string publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            var (hrp, bytes) = Bech32.Decode(publicKey);
            if (string.Equals(hrp, "age1pq", StringComparison.Ordinal))
                return new MlKem768X25519AgeRecipient(bytes);
            if (hrp.StartsWith("age1", StringComparison.Ordinal))
                return new AgePluginRecipient(publicKey);
            if (!string.Equals(hrp, "age", StringComparison.Ordinal) || bytes.Length != 32)
                throw new FormatException("The age public key is invalid.");

            return new X25519AgeRecipient(bytes);
        }

        /// <summary>
        /// Creates an SSH recipient from an authorized_keys line.
        /// </summary>
        /// <param name="authorizedKey">The SSH authorized key text.</param>
        /// <returns>An SSH Ed25519 or RSA recipient.</returns>
        /// <remarks>
        /// Ed25519 and RSA keys of at least 2048 bits are supported. Authorized-key
        /// options and comments are accepted but are not enforced.
        /// <example>
        /// <code lang="csharp">
        /// var recipient = AgeRecipient.FromSshPublicKey(authorizedKey);
        /// Console.WriteLine(recipient.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeRecipient FromSshPublicKey(string authorizedKey)
        {
            ArgumentNullException.ThrowIfNull(authorizedKey);
            var parsed = SshAuthorizedKey.Parse(authorizedKey);
            var publicKey = parsed.ToPublicKeyText();
            if (string.Equals(parsed.Type, "ssh-ed25519", StringComparison.Ordinal))
            {
                var ed25519 = SshEd25519Key.ParsePublicKey(publicKey);
                return new SshEd25519AgeRecipient(ed25519.curve25519PublicKey, ed25519.wireKey);
            }

            if (string.Equals(parsed.Type, "ssh-rsa", StringComparison.Ordinal))
            {
                var rsa = SshRsaKey.ParsePublicKey(publicKey);
                return new SshRsaAgeRecipient(rsa.parameters, rsa.wireKey);
            }

            throw new FormatException("Only ssh-ed25519 and ssh-rsa public keys are supported.");
        }

        /// <summary>
        /// Creates a passphrase recipient using the age scrypt stanza.
        /// </summary>
        /// <param name="passphrase">The UTF-8 passphrase.</param>
        /// <param name="workFactor">
        /// The scrypt log2 cost. Age default is 18. Values from 1 through 30 are
        /// accepted.
        /// </param>
        /// <returns>A scrypt passphrase recipient.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="passphrase"/> is null.</exception>
        /// <exception cref="ArgumentException">The passphrase is empty.</exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// The work factor is outside 1 through 30.
        /// </exception>
        /// <remarks>
        /// A passphrase recipient must be the only recipient on a file, which the age
        /// specification requires and <see cref="AgeFile.Encrypt"/> enforces.
        /// </remarks>
        public static AgeRecipient FromPassphrase(
            string passphrase,
            int workFactor = ScryptAge.DefaultWorkFactor)
        {
            ArgumentNullException.ThrowIfNull(passphrase);
            if (passphrase.Length == 0)
            {
                throw new ArgumentException("The passphrase must not be empty.", nameof(passphrase));
            }

            if (Encoding.UTF8.GetByteCount(passphrase) > AgeIdentity.MaximumSecretBytes)
            {
                throw new ArgumentException(
                    "The passphrase is too large.",
                    nameof(passphrase));
            }

            ScryptAge.ValidateWorkFactor(workFactor);
            return new ScryptAgeRecipient(Encoding.UTF8.GetBytes(passphrase), workFactor);
        }

        /// <summary>
        /// Wraps a file key for this recipient.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <returns>One or more recipient stanzas.</returns>
        public abstract IReadOnlyList<Stanza> Wrap(byte[] fileKey);

        /// <summary>
        /// Clears any secret held by the recipient.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="Dispose()"/>.
        /// </param>
        /// <remarks>
        /// The base implementation does nothing.
        /// </remarks>
        protected virtual void Dispose(bool disposing)
        {
        }
    }
}
