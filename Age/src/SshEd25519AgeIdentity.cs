using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// An age identity for an SSH Ed25519 private key, through the <c>ssh-ed25519</c>
    /// stanza the age specification defines for SSH keys.
    /// </summary>
    internal sealed class SshEd25519AgeIdentity : AgeIdentity
    {
        private const string Label = "age-encryption.org/v1/ssh-ed25519";

        private readonly byte[] privateKey;
        private readonly byte[] curve25519PublicKey;

        private readonly byte[] wireKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="SshEd25519AgeIdentity"/> class
        /// and converts the Ed25519 key to the X25519 form the stanza needs.
        /// </summary>
        /// <param name="seed">The 32-byte Ed25519 seed.</param>
        /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        /// <exception cref="ArgumentException">The public key has no Montgomery form.</exception>
        internal SshEd25519AgeIdentity(byte[] seed, byte[] publicKey, byte[] wireKey)
        {
            byte[]? convertedPrivateKey = null;
            byte[]? convertedPublicKey = null;
            try
            {
                convertedPrivateKey = ConvertPrivateKey(seed);
                convertedPublicKey = Ed25519Conversion.PublicKeyToX25519(publicKey);
                this.privateKey = convertedPrivateKey;
                this.curve25519PublicKey = convertedPublicKey;
                this.wireKey = wireKey;
                convertedPrivateKey = null;
                convertedPublicKey = null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
                if (convertedPrivateKey is not null)
                    CryptographicOperations.ZeroMemory(convertedPrivateKey);

                if (convertedPublicKey is not null)
                    CryptographicOperations.ZeroMemory(convertedPublicKey);
            }
        }

        /// <inheritdoc/>
        public override string Kind => "ssh-ed25519";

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
                if (!string.Equals(stanza.Type, "ssh-ed25519", StringComparison.Ordinal))
                    continue;

                if (stanza.Args.Length != 2)
                    throw new FormatException("invalid ssh-ed25519 recipient block");

                var ephemeralShare = AgeBase64.Decode(stanza.Args[1]);
                if (ephemeralShare.Length != 32)
                    throw new FormatException("invalid ssh-ed25519 recipient block");

                if (!string.Equals(stanza.Args[0], fingerprint, StringComparison.Ordinal))
                    continue;

                byte[]? sharedSecret = null;
                byte[]? tweakedSecret = null;
                byte[]? wrapKey = null;
                byte[]? fileKey = null;
                var salt = new byte[64];
                try
                {
                    sharedSecret = X25519.ScalarMult(this.privateKey, ephemeralShare);
                    if (sharedSecret.All(static b => b == 0))
                        throw new CryptographicException("invalid X25519 recipient");

                    tweakedSecret = SshEd25519AgeRecipient.TweakSharedSecret(sharedSecret, this.wireKey);
                    ephemeralShare.CopyTo(salt);
                    this.curve25519PublicKey.CopyTo(salt.AsSpan(32));

                    wrapKey = CryptoPrimitives.Hkdf(tweakedSecret, salt, Label);
                    fileKey = CryptoPrimitives.AeadDecrypt(wrapKey, stanza.Body);
                    if (fileKey is not null)
                    {
                        var result = fileKey;
                        fileKey = null;
                        return result;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(ephemeralShare);
                    CryptographicOperations.ZeroMemory(salt);
                    if (sharedSecret is not null)
                    {
                        CryptographicOperations.ZeroMemory(sharedSecret);
                    }

                    if (tweakedSecret is not null)
                    {
                        CryptographicOperations.ZeroMemory(tweakedSecret);
                    }

                    if (wrapKey is not null)
                    {
                        CryptographicOperations.ZeroMemory(wrapKey);
                    }

                    if (fileKey is not null)
                    {
                        CryptographicOperations.ZeroMemory(fileKey);
                    }
                }
            }

            return null;
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            CryptographicOperations.ZeroMemory(this.privateKey);
            base.Dispose(disposing);
        }

        private static byte[] ConvertPrivateKey(byte[] seed)
        {
            var privateKey = new byte[32];
            KeyAgreement.ConvertPrivateKey(DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519, seed, privateKey);
            return privateKey;
        }
    }
}
