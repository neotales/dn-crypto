using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// An age identity that holds a native age X25519 key.
    /// </summary>
    /// <remarks>
    /// The public key is derived from the private key once, in the constructor, so the
    /// <c>X25519</c> stanza salt can be rebuilt on the way out without holding two
    /// copies of a key the caller already has.
    /// </remarks>
    internal sealed class X25519AgeIdentity : AgeIdentity
    {
        private readonly byte[] privateKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="X25519AgeIdentity"/> class.
        /// </summary>
        /// <param name="privateKey">The 32-byte age X25519 private key.</param>
        internal X25519AgeIdentity(byte[] privateKey)
        {
            this.privateKey = privateKey;
            this.publicKey = X25519.ScalarMultBase(privateKey);
        }

        private readonly byte[] publicKey;

        /// <inheritdoc/>
        public override string Kind => "X25519";

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            var salt = new byte[64];

            try
            {
                foreach (var stanza in stanzas)
                {
                    if (!string.Equals(stanza.Type, "X25519", StringComparison.Ordinal))
                        continue;

                    if (stanza.Args.Length != 1 || stanza.Body.Length != 32)
                    {
                        throw new AgeException("The X25519 recipient stanza is malformed.");
                    }

                    byte[]? ephemeralShare = null;
                    byte[]? sharedSecret = null;
                    byte[]? wrapKey = null;
                    byte[]? fileKey = null;
                    try
                    {
                        try
                        {
                            ephemeralShare = AgeBase64.Decode(stanza.Args[0]);
                        }
                        catch (FormatException exception)
                        {
                            throw new AgeException(
                                "The X25519 recipient stanza argument is invalid.",
                                exception);
                        }

                        if (ephemeralShare.Length != 32)
                        {
                            throw new AgeException("The X25519 recipient stanza is malformed.");
                        }

                        sharedSecret = X25519.ScalarMult(this.privateKey, ephemeralShare);
                        if (sharedSecret.All(static b => b == 0))
                        {
                            throw new AgeException("The X25519 shared secret is invalid.");
                        }

                        ephemeralShare.CopyTo(salt);
                        this.publicKey.CopyTo(salt.AsSpan(32));

                        wrapKey = CryptoPrimitives.Hkdf(
                            sharedSecret,
                            salt,
                            "age-encryption.org/v1/X25519");
                        fileKey = CryptoPrimitives.AeadDecrypt(wrapKey, stanza.Body);
                        if (fileKey is { Length: 16 })
                        {
                            var result = fileKey;
                            fileKey = null;
                            return result;
                        }
                    }
                    finally
                    {
                        if (ephemeralShare is not null)
                        {
                            CryptographicOperations.ZeroMemory(ephemeralShare);
                        }

                        if (sharedSecret is not null)
                        {
                            CryptographicOperations.ZeroMemory(sharedSecret);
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
            }
            finally
            {
                CryptographicOperations.ZeroMemory(salt);
            }

            throw new AgeIdentityMismatchException(this.Kind);
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            CryptographicOperations.ZeroMemory(this.privateKey);
            base.Dispose(disposing);
        }
    }
}
