using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides algorithm-neutral digital-signature operations.
    /// </summary>
    public static class DigitalSignature
    {
        /// <summary>
        /// Gets the private-key length in bytes for an algorithm.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <returns>The private key size in bytes, or the value <see cref="ArgumentOutOfRangeException"/> carries for an algorithm this package does not implement.</returns>
        public static int GetPrivateKeySize(DigitalSignatureAlgorithm algorithm)
        {
            return algorithm switch
            {
                DigitalSignatureAlgorithm.Ed25519 => 32,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Gets the public-key length in bytes for an algorithm.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <returns>The public key size in bytes, or the value <see cref="ArgumentOutOfRangeException"/> carries for an algorithm this package does not implement.</returns>
        public static int GetPublicKeySize(DigitalSignatureAlgorithm algorithm)
        {
            return algorithm switch
            {
                DigitalSignatureAlgorithm.Ed25519 => 32,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Gets the signature length in bytes for an algorithm.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <returns>The signature size in bytes, or the value <see cref="ArgumentOutOfRangeException"/> carries for an algorithm this package does not implement.</returns>
        public static int GetSignatureSize(DigitalSignatureAlgorithm algorithm)
        {
            return algorithm switch
            {
                DigitalSignatureAlgorithm.Ed25519 => 64,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Creates a random private key.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <param name="privateKey">A span of the private key length to write the new key into.</param>
        public static void GeneratePrivateKey(DigitalSignatureAlgorithm algorithm, Span<byte> privateKey)
        {
            RequireLength(privateKey, GetPrivateKeySize(algorithm), nameof(privateKey));
            RandomNumberGenerator.Fill(privateKey);
        }

        /// <summary>
        /// Derives a public key from a private key.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <param name="privateKey">The private key to derive the public key from.</param>
        /// <param name="publicKey">A span of the public key length to write the public key into.</param>
        public static void GeneratePublicKey(DigitalSignatureAlgorithm algorithm, ReadOnlySpan<byte> privateKey, Span<byte> publicKey)
        {
            RequireLength(privateKey, GetPrivateKeySize(algorithm), nameof(privateKey));
            RequireLength(publicKey, GetPublicKeySize(algorithm), nameof(publicKey));

            switch (algorithm)
            {
                case DigitalSignatureAlgorithm.Ed25519:
                    Ed25519Operations.GeneratePublicKey(privateKey, publicKey);
                    return;
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
        }

        /// <summary>
        /// Creates a signature for a message.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <param name="message">The message that was signed.</param>
        /// <param name="privateKey">The private key to sign with, of the length the algorithm requires.</param>
        /// <param name="signature">A span of the signature length to write the signature into.</param>
        public static void Sign(
            DigitalSignatureAlgorithm algorithm,
            ReadOnlySpan<byte> message,
            ReadOnlySpan<byte> privateKey,
            Span<byte> signature)
        {
            RequireLength(privateKey, GetPrivateKeySize(algorithm), nameof(privateKey));
            RequireLength(signature, GetSignatureSize(algorithm), nameof(signature));

            switch (algorithm)
            {
                case DigitalSignatureAlgorithm.Ed25519:
                    Ed25519Operations.Sign(message, privateKey, signature);
                    return;
                default:
                    throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
        }

        /// <summary>
        /// Verifies a signature for a message.
        /// </summary>
        /// <param name="algorithm">The signature algorithm to use.</param>
        /// <param name="message">The message that was signed.</param>
        /// <param name="publicKey">The public key that corresponds to the signing key.</param>
        /// <param name="signature">The signature to check, of the signature length.</param>
        /// <returns><see langword="true"/> when the signature is valid for the message under the key; <see langword="false"/> otherwise, including for a malformed signature.</returns>
        public static bool Verify(
            DigitalSignatureAlgorithm algorithm,
            ReadOnlySpan<byte> message,
            ReadOnlySpan<byte> publicKey,
            ReadOnlySpan<byte> signature)
        {
            if (publicKey.Length != GetPublicKeySize(algorithm) ||
                signature.Length != GetSignatureSize(algorithm))
            {
                return false;
            }

            return algorithm switch
            {
                DigitalSignatureAlgorithm.Ed25519 => Ed25519Operations.Verify(message, publicKey, signature),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        private static void RequireLength(ReadOnlySpan<byte> value, int length, string parameterName)
        {
            if (value.Length != length)
            {
                throw new ArgumentException($"The value requires {length} bytes.", parameterName);
            }
        }
    }
}
