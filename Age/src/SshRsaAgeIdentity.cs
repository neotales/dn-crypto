using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// An age identity for an SSH RSA private key, through the <c>ssh-rsa</c> stanza
    /// the age specification defines for SSH keys.
    /// </summary>
    /// <remarks>
    /// RSA-OAEP is not a key agreement, so there is no tweak and no ephemeral share:
    /// the stanza names the recipient by fingerprint and its body is the OAEP
    /// encryption of the file key under the labelled string
    /// <c>age-encryption.org/v1/ssh-rsa</c>.
    /// </remarks>
    internal sealed class SshRsaAgeIdentity : AgeIdentity
    {
        private const string Label = "age-encryption.org/v1/ssh-rsa";
        private static readonly byte[] labelBytes = Encoding.ASCII.GetBytes(Label);

        private readonly byte[] wireKey;
        private RSAParameters privateKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="SshRsaAgeIdentity"/> class.
        /// </summary>
        /// <param name="privateKey">The RSA private key, which is copied.</param>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        /// <exception cref="ArgumentException">The key is smaller than 2048 bits.</exception>
        internal SshRsaAgeIdentity(RSAParameters privateKey, byte[] wireKey)
        {
            SshRsaKey.ValidateKeySize(privateKey);
            this.privateKey = SshRsaKey.CloneParameters(privateKey);
            this.wireKey = [.. wireKey];
        }

        /// <inheritdoc/>
        public override string Kind => "ssh-rsa";

        /// <summary>
        /// Gets the SSH wire encoding of the public key.
        /// </summary>
        internal byte[] WireKey => this.wireKey;

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            var fingerprint = SshFingerprint.Create(this.wireKey);
            foreach (var stanza in stanzas)
            {
                if (!string.Equals(stanza.Type, "ssh-rsa", StringComparison.Ordinal))
                    continue;

                if (stanza.Args.Length != 1)
                    throw new FormatException("invalid ssh-rsa recipient block");

                if (!string.Equals(stanza.Args[0], fingerprint, StringComparison.Ordinal))
                    continue;

                try
                {
                    if (RsaOaep.TryDecrypt(
                            stanza.Body,
                            this.privateKey,
                            HashAlgorithmName.SHA256,
                            labelBytes,
                            out var fileKey))
                    {
                        return fileKey;
                    }
                }
                catch (CryptographicException)
                {
                    // OAEP failures are non-matches so fingerprint collisions can
                    // continue to a later stanza.
                }
            }

            return null;
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            Zero(this.privateKey.D);
            Zero(this.privateKey.P);
            Zero(this.privateKey.Q);
            Zero(this.privateKey.DP);
            Zero(this.privateKey.DQ);
            Zero(this.privateKey.InverseQ);
            base.Dispose(disposing);
        }

        private static void Zero(byte[]? value)
        {
            if (value is not null)
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
    }
}
