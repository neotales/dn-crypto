using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// Adapts the shared X25519 primitive to age recipient processing.
    /// </summary>
    internal static class X25519
    {
        /// <summary>
        /// Multiplies the X25519 base point by a scalar, which is the public key for
        /// that private key.
        /// </summary>
        /// <param name="scalar">The 32-byte private key.</param>
        /// <returns>The 32-byte public key.</returns>
        public static byte[] ScalarMultBase(ReadOnlySpan<byte> scalar)
        {
            var result = new byte[KeyAgreement.GetPublicKeySize(KeyAgreementAlgorithm.X25519)];

            try
            {
                KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, scalar, result);
                return result;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(result);
                throw;
            }
        }

        /// <summary>
        /// Performs the X25519 scalar multiplication, which is the age shared secret
        /// for an <c>X25519</c> stanza.
        /// </summary>
        /// <param name="scalar">The 32-byte private key.</param>
        /// <param name="point">The 32-byte peer public key.</param>
        /// <returns>The 32-byte shared secret.</returns>
        public static byte[] ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> point)
        {
            var result = new byte[KeyAgreement.GetPublicKeySize(KeyAgreementAlgorithm.X25519)];

            try
            {
                _ = KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, scalar, point, result);
                return result;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(result);
                throw;
            }
        }
    }
}
