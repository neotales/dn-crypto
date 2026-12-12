using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// An age recipient for an SSH RSA public key, through the <c>ssh-rsa</c> stanza
    /// the age specification defines for SSH keys.
    /// </summary>
    internal sealed class SshRsaAgeRecipient : AgeRecipient
    {
        private const string Label = "age-encryption.org/v1/ssh-rsa";
        private static readonly byte[] labelBytes = Encoding.ASCII.GetBytes(Label);

        private readonly RSAParameters publicKey;
        private readonly byte[] wireKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="SshRsaAgeRecipient"/> class.
        /// </summary>
        /// <param name="publicKey">The RSA public key.</param>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        /// <exception cref="ArgumentException">The key is smaller than 2048 bits.</exception>
        internal SshRsaAgeRecipient(RSAParameters publicKey, byte[] wireKey)
        {
            SshRsaKey.ValidateKeySize(publicKey);
            this.publicKey = publicKey;
            this.wireKey = wireKey;
        }

        /// <inheritdoc/>
        public override string Kind => "ssh-rsa";

        /// <summary>
        /// Gets the SSH wire encoding of the public key.
        /// </summary>
        internal byte[] WireKey => this.wireKey;

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            SshRsaKey.ValidateKeySize(this.publicKey);
            var body = RsaOaep.Encrypt(
                fileKey,
                this.publicKey,
                HashAlgorithmName.SHA256,
                labelBytes);
            return
            [
                new Stanza("ssh-rsa", [SshFingerprint.Create(this.wireKey)], body),
            ];
        }
    }
}
