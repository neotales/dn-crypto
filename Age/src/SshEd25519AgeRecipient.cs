using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// An age recipient for an SSH Ed25519 public key, through the <c>ssh-ed25519</c>
    /// stanza the age specification defines for SSH keys.
    /// </summary>
    /// <remarks>
    /// The stanza carries the fingerprint of the SSH wire key and an ephemeral share.
    /// The wire key is not used as key material directly: it is hashed into a tweak
    /// that is applied to the X25519 shared secret, so two SSH keys that share an
    /// Ed25519 seed still produce different wrap keys.
    /// </remarks>
    internal sealed class SshEd25519AgeRecipient : AgeRecipient
    {
        private const string Label = "age-encryption.org/v1/ssh-ed25519";

        private readonly byte[] curve25519PublicKey;
        private readonly byte[] wireKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="SshEd25519AgeRecipient"/> class.
        /// </summary>
        /// <param name="curve25519PublicKey">
        /// The Ed25519 public key converted to its X25519 form.
        /// </param>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        internal SshEd25519AgeRecipient(byte[] curve25519PublicKey, byte[] wireKey)
        {
            this.curve25519PublicKey = curve25519PublicKey;
            this.wireKey = wireKey;
        }

        /// <summary>
        /// Applies the wire key tweak to an X25519 shared secret.
        /// </summary>
        /// <param name="sharedSecret">The X25519 shared secret.</param>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        /// <returns>The tweaked shared secret.</returns>
        internal static byte[] TweakSharedSecret(byte[] sharedSecret, byte[] wireKey)
        {
            var tweak = CryptoPrimitives.Hkdf([], wireKey, Label);
            try
            {
                return X25519.ScalarMult(tweak, sharedSecret);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(tweak);
            }
        }

        /// <inheritdoc/>
        public override string Kind => "ssh-ed25519";

        /// <summary>
        /// Gets the SSH wire encoding of the public key, which the stanza identifies
        /// the recipient by and which the tweak is derived from.
        /// </summary>
        internal byte[] WireKey => this.wireKey;

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            var ephemeralSecret = RandomNumberGenerator.GetBytes(32);
            var ephemeralShare = X25519.ScalarMultBase(ephemeralSecret);
            var sharedSecret = X25519.ScalarMult(ephemeralSecret, this.curve25519PublicKey);
            var salt = new byte[64];
            byte[]? tweakedSecret = null;
            byte[]? wrapKey = null;
            try
            {
                tweakedSecret = TweakSharedSecret(sharedSecret, this.wireKey);
                ephemeralShare.CopyTo(salt);
                this.curve25519PublicKey.CopyTo(salt.AsSpan(32));
                wrapKey = CryptoPrimitives.Hkdf(tweakedSecret, salt, Label);

                return
                [
                    new Stanza(
                        "ssh-ed25519",
                        [SshFingerprint.Create(this.wireKey), AgeBase64.Encode(ephemeralShare)],
                        CryptoPrimitives.AeadEncrypt(wrapKey, fileKey)),
                ];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ephemeralSecret);
                CryptographicOperations.ZeroMemory(ephemeralShare);
                CryptographicOperations.ZeroMemory(sharedSecret);
                CryptographicOperations.ZeroMemory(salt);
                if (tweakedSecret is not null)
                {
                    CryptographicOperations.ZeroMemory(tweakedSecret);
                }

                if (wrapKey is not null)
                {
                    CryptographicOperations.ZeroMemory(wrapKey);
                }
            }
        }
    }
}
