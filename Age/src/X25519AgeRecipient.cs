using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// An age recipient that holds a native age X25519 public key.
    /// </summary>
    internal sealed class X25519AgeRecipient : AgeRecipient
    {
        private readonly byte[] publicKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="X25519AgeRecipient"/> class.
        /// </summary>
        /// <param name="publicKey">The 32-byte age X25519 public key.</param>
        internal X25519AgeRecipient(byte[] publicKey)
        {
            this.publicKey = publicKey;
        }

        /// <inheritdoc/>
        public override string Kind => "X25519";

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            var ephemeralSecret = RandomNumberGenerator.GetBytes(32);
            var ephemeralShare = X25519.ScalarMultBase(ephemeralSecret);
            var sharedSecret = X25519.ScalarMult(ephemeralSecret, this.publicKey);
            var salt = new byte[64];
            byte[]? wrapKey = null;
            try
            {
                if (sharedSecret.All(static value => value == 0))
                    throw new CryptographicException("The X25519 shared secret is all zero.");

                ephemeralShare.CopyTo(salt);
                this.publicKey.CopyTo(salt.AsSpan(32));
                wrapKey = CryptoPrimitives.Hkdf(sharedSecret, salt, "age-encryption.org/v1/X25519");
                return
                [
                    new Stanza(
                        "X25519",
                        [AgeBase64.Encode(ephemeralShare)],
                        CryptoPrimitives.AeadEncrypt(wrapKey, fileKey)),
                ];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ephemeralSecret);
                CryptographicOperations.ZeroMemory(ephemeralShare);
                CryptographicOperations.ZeroMemory(sharedSecret);
                CryptographicOperations.ZeroMemory(salt);
                if (wrapKey is not null)
                {
                    CryptographicOperations.ZeroMemory(wrapKey);
                }
            }
        }
    }
}
