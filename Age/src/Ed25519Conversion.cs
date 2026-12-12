using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// The Ed25519 to X25519 public key conversion the <c>ssh-ed25519</c> recipient
    /// stanza needs, which RFC 7748 does not define and age defines as the birational
    /// map between the two curves.
    /// </summary>
    internal static class Ed25519Conversion
    {
        /// <summary>
        /// Converts an Ed25519 public key to the X25519 key the age stanza wraps to.
        /// </summary>
        /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
        /// <returns>The 32-byte X25519 public key.</returns>
        /// <exception cref="ArgumentException">
        /// The key is the wrong length, or it has no Montgomery form.
        /// </exception>
        public static byte[] PublicKeyToX25519(ReadOnlySpan<byte> publicKey)
        {
            if (publicKey.Length != 32)
                throw new ArgumentException("Ed25519 public keys must be 32 bytes.", nameof(publicKey));

            var converted = new byte[32];
            if (!KeyAgreement.TryConvertPublicKey(DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519, publicKey, converted))
            {
                CryptographicOperations.ZeroMemory(converted);
                throw new ArgumentException("The Ed25519 public key is invalid.", nameof(publicKey));
            }

            return converted;
        }
    }
}
