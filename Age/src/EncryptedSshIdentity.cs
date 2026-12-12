using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Represents an SSH identity backed by a passphrase-protected private key.
    /// </summary>
    /// <remarks>
    /// The passphrase callback is not invoked until a matching age recipient stanza
    /// is encountered. The decrypted identity is cached only after the private key
    /// has been parsed and matched to the public key the caller supplied. This type
    /// never prompts: a caller that wants a prompt supplies the callback.
    /// <para>
    /// The byte-array callback transfers ownership of the array it returns. The
    /// identity clears it after every unwrap, including on failure, so a caller that
    /// must keep the value returns a copy.
    /// </para>
    /// </remarks>
    public class EncryptedSshIdentity : AgeIdentity
    {
        private readonly byte[] encryptedPrivateKey;
        private readonly Func<byte[]?> passphraseCallback;
        private readonly byte[] wireKey;
        private readonly AgeRecipient recipient;
        private AgeIdentity? decrypted;

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptedSshIdentity"/> class.
        /// Initializes an encrypted SSH identity from a public key and callback.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM bytes.</param>
        /// <param name="passphraseCallback">The callback that supplies passphrase bytes.</param>
        public EncryptedSshIdentity(
            string publicKey,
            byte[] encryptedPrivateKey,
            Func<byte[]?> passphraseCallback)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            ArgumentNullException.ThrowIfNull(encryptedPrivateKey);
            ArgumentNullException.ThrowIfNull(passphraseCallback);
            if (encryptedPrivateKey.Length == 0)
                throw new ArgumentException("The encrypted private key must not be empty.", nameof(encryptedPrivateKey));

            if (encryptedPrivateKey.Length > AgeIdentity.MaximumSecretBytes)
            {
                throw new ArgumentException(
                    "The encrypted private key is too large.",
                    nameof(encryptedPrivateKey));
            }

            this.recipient = AgeRecipient.FromSshPublicKey(publicKey);
            this.wireKey = GetWireKey(this.recipient);
            this.encryptedPrivateKey = [.. encryptedPrivateKey];
            this.passphraseCallback = passphraseCallback;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptedSshIdentity"/> class.
        /// Initializes an encrypted SSH identity with a UTF-8 passphrase callback.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM text.</param>
        /// <param name="passphraseCallback">The callback that supplies a passphrase.</param>
        public EncryptedSshIdentity(
            string publicKey,
            string encryptedPrivateKey,
            Func<string?> passphraseCallback)
            : this(
                publicKey,
                EncodePrivateKey(encryptedPrivateKey),
                WrapCallback(passphraseCallback))
        {
        }

        /// <inheritdoc />
        public override string Kind => this.recipient.Kind;

        /// <summary>
        /// Initializes a new instance of the <see cref="EncryptedSshIdentity"/> class.
        /// Initializes an encrypted SSH identity from PEM text and a byte callback.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM text.</param>
        /// <param name="passphraseCallback">The callback that supplies passphrase bytes.</param>
        public EncryptedSshIdentity(
            string publicKey,
            string encryptedPrivateKey,
            Func<byte[]?> passphraseCallback)
            : this(publicKey, EncodePrivateKey(encryptedPrivateKey), passphraseCallback)
        {
        }

        /// <summary>
        /// Gets the recipient represented by the supplied public key.
        /// </summary>
        /// <returns>The public SSH recipient.</returns>
        public AgeRecipient Recipient()
        {
            return this.recipient;
        }

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            if (this.decrypted is not null)
                return this.decrypted.Unwrap(stanzas);

            var fingerprint = SshFingerprint.Create(this.wireKey);
            var matches = false;
            foreach (var stanza in stanzas)
            {
                if (!string.Equals(stanza.Type, this.Kind, StringComparison.Ordinal))
                    continue;

                if (stanza.Args.Length == 0)
                    throw new FormatException($"invalid {this.Kind} recipient block");

                if (!string.Equals(stanza.Args[0], fingerprint, StringComparison.Ordinal))
                    continue;

                matches = true;
                break;
            }

            if (!matches)
                return null;

            var passphrase = this.passphraseCallback();
            if (passphrase is null)
                throw new CryptographicException("The SSH passphrase callback returned no passphrase.");

            try
            {
                var identity = ParseIdentity(this.encryptedPrivateKey, passphrase);
                if (!string.Equals(identity.Kind, this.Kind, StringComparison.Ordinal) ||
                    !CryptographicOperations.FixedTimeEquals(this.wireKey, GetWireKey(identity)))
                {
                    identity.Dispose();
                    throw new InvalidOperationException("mismatched private and public SSH key");
                }

                this.decrypted = identity;
                return this.decrypted.Unwrap(stanzas);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passphrase);
            }
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            var identity = this.decrypted;
            this.decrypted = null;
            identity?.Dispose();
            CryptographicOperations.ZeroMemory(this.encryptedPrivateKey);
            base.Dispose(disposing);
        }

        private static byte[] GetWireKey(AgeRecipient recipient)
        {
            return recipient switch
            {
                SshEd25519AgeRecipient ed25519 => ed25519.WireKey,
                SshRsaAgeRecipient rsa => rsa.WireKey,
                _ => throw new FormatException("The SSH public key type is not supported."),
            };
        }

        private static byte[] GetWireKey(AgeIdentity identity)
        {
            return identity switch
            {
                SshEd25519AgeIdentity ed25519 => ed25519.WireKey,
                SshRsaAgeIdentity rsa => rsa.WireKey,
                _ => throw new InvalidOperationException("The decrypted SSH key type is not supported."),
            };
        }

        private static AgeIdentity ParseIdentity(byte[] encryptedPrivateKey, byte[] passphrase)
        {
            var pem = Encoding.ASCII.GetString(encryptedPrivateKey);
            return AgeIdentity.FromSshPrivateKey(pem, passphrase);
        }

        private static byte[] EncodePrivateKey(string encryptedPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(encryptedPrivateKey);
            if (Encoding.UTF8.GetByteCount(encryptedPrivateKey) > AgeIdentity.MaximumSecretBytes)
            {
                throw new ArgumentException(
                    "The encrypted private key is too large.",
                    nameof(encryptedPrivateKey));
            }

            return Encoding.UTF8.GetBytes(encryptedPrivateKey);
        }

        private static Func<byte[]?> WrapCallback(Func<string?> callback)
        {
            ArgumentNullException.ThrowIfNull(callback);
            return () =>
            {
                var passphrase = callback();
                return passphrase is null ? null : Encoding.UTF8.GetBytes(passphrase);
            };
        }
    }
}
