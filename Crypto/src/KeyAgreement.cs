using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides algorithm-neutral public-key agreement operations.
    /// </summary>
    public static class KeyAgreement
    {
        /// <summary>
        /// Gets the private-key size for <paramref name="algorithm"/>.
        /// </summary>
        /// <param name="algorithm">The key agreement algorithm to use.</param>
        /// <returns>The private key size in bytes, or the value <see cref="ArgumentOutOfRangeException"/> carries for an algorithm this package does not implement.</returns>
        public static int GetPrivateKeySize(KeyAgreementAlgorithm algorithm)
        {
            return algorithm switch
            {
                KeyAgreementAlgorithm.X25519 => 32,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Gets the public-key size for <paramref name="algorithm"/>.
        /// </summary>
        /// <param name="algorithm">The key agreement algorithm to use.</param>
        /// <returns>The public key size in bytes, or the value <see cref="ArgumentOutOfRangeException"/> carries for an algorithm this package does not implement.</returns>
        public static int GetPublicKeySize(KeyAgreementAlgorithm algorithm)
        {
            return algorithm switch
            {
                KeyAgreementAlgorithm.X25519 => 32,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Generates a private key into caller-owned storage.
        /// </summary>
        /// <param name="algorithm">The key agreement algorithm to use.</param>
        /// <param name="destination">A span the size of a private key to write the new key into.</param>
        public static void GeneratePrivateKey(KeyAgreementAlgorithm algorithm, Span<byte> destination)
        {
            ValidatePrivateKeyDestination(algorithm, destination);
            RandomNumberGenerator.Fill(destination);
        }

        /// <summary>
        /// Derives the public key for a private key into caller-owned storage.
        /// </summary>
        /// <param name="algorithm">The key agreement algorithm to use.</param>
        /// <param name="privateKey">The private key, of the length the algorithm requires.</param>
        /// <param name="destination">A span the size of a public key to write it into.</param>
        public static void DerivePublicKey(KeyAgreementAlgorithm algorithm, ReadOnlySpan<byte> privateKey, Span<byte> destination)
        {
            ValidatePrivateKey(algorithm, privateKey);
            ValidatePublicKeyDestination(algorithm, destination);
            Span<byte> basePoint = stackalloc byte[32];
            basePoint[0] = 9;

            try
            {
                if (!TryDeriveSharedSecret(algorithm, privateKey, basePoint, destination))
                {
                    throw new CryptographicException(
                        "The key agreement produced an all-zero public key.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(basePoint);
            }
        }

        /// <summary>
        /// Attempts to derive a nonzero shared secret into caller-owned storage.
        /// </summary>
        /// <remarks>
        /// A false result means the peer public key produced an all-zero shared
        /// secret. In that case this method clears <paramref name="destination"/>.
        /// </remarks>
        /// <param name="algorithm">The key agreement algorithm to use.</param>
        /// <param name="privateKey">The private key, of the length the algorithm requires.</param>
        /// <param name="peerPublicKey">The peer's public key, of the length the algorithm requires.</param>
        /// <param name="destination">A span the size of the shared secret to write it into.</param>
        /// <returns><see langword="true"/> when the shared secret was written; <see langword="false"/> when a public key of that shape is a low order point and no secret exists.</returns>
        public static bool TryDeriveSharedSecret(
            KeyAgreementAlgorithm algorithm,
            ReadOnlySpan<byte> privateKey,
            ReadOnlySpan<byte> peerPublicKey,
            Span<byte> destination)
        {
            ValidatePrivateKey(algorithm, privateKey);
            ValidatePublicKey(algorithm, peerPublicKey);
            ValidateSharedSecretDestination(algorithm, destination);

            return algorithm switch
            {
                KeyAgreementAlgorithm.X25519 => X25519Operations.TryDeriveSharedSecret(privateKey, peerPublicKey, destination),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }

        /// <summary>
        /// Attempts to convert a signature public key to an agreement public key.
        /// </summary>
        /// <remarks>
        /// This operation validates the source point and clears the destination when it
        /// cannot be represented safely by the destination agreement algorithm.
        /// </remarks>
        /// <param name="sourceAlgorithm">The algorithm <paramref name="sourcePublicKey"/> is for.</param>
        /// <param name="destinationAlgorithm">The algorithm to convert to.</param>
        /// <param name="sourcePublicKey">The public key to convert, of the source algorithm's public key size.</param>
        /// <param name="destinationPublicKey">A span the size of a destination public key to write it into.</param>
        /// <returns><see langword="true"/> when the key was converted; <see langword="false"/> when the source algorithm is Ed25519 and the point is not one that converts.</returns>
        public static bool TryConvertPublicKey(
            DigitalSignatureAlgorithm sourceAlgorithm,
            KeyAgreementAlgorithm destinationAlgorithm,
            ReadOnlySpan<byte> sourcePublicKey,
            Span<byte> destinationPublicKey)
        {
            ValidatePublicKeyDestination(destinationAlgorithm, destinationPublicKey);

            if (sourcePublicKey.Length != DigitalSignature.GetPublicKeySize(sourceAlgorithm))
            {
                CryptographicOperations.ZeroMemory(destinationPublicKey);
                return false;
            }

            return (sourceAlgorithm, destinationAlgorithm) switch
            {
                (DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519) =>
                    Ed25519Point.TryConvertToMontgomeryU(sourcePublicKey, destinationPublicKey),
                _ => throw new ArgumentException("The requested public-key conversion is unsupported.", nameof(destinationAlgorithm)),
            };
        }

        /// <summary>
        /// Converts a signature private key to an agreement private key.
        /// </summary>
        /// <remarks>
        /// This method supports only conversions defined by the relevant algorithm RFCs.
        /// Callers own and must clear the destination key material when it is no longer needed.
        /// </remarks>
        /// <param name="sourceAlgorithm">The algorithm <paramref name="sourcePrivateKey"/> is for.</param>
        /// <param name="destinationAlgorithm">The algorithm to convert to.</param>
        /// <param name="sourcePrivateKey">The private key to convert, of the source algorithm's private key size.</param>
        /// <param name="destinationPrivateKey">A span the size of a destination private key to write it into.</param>
        public static void ConvertPrivateKey(
            DigitalSignatureAlgorithm sourceAlgorithm,
            KeyAgreementAlgorithm destinationAlgorithm,
            ReadOnlySpan<byte> sourcePrivateKey,
            Span<byte> destinationPrivateKey)
        {
            if (sourcePrivateKey.Length != DigitalSignature.GetPrivateKeySize(sourceAlgorithm))
            {
                throw new ArgumentException("The source private key has an invalid length.", nameof(sourcePrivateKey));
            }

            ValidatePrivateKeyDestination(destinationAlgorithm, destinationPrivateKey);

            switch (sourceAlgorithm, destinationAlgorithm)
            {
                case (DigitalSignatureAlgorithm.Ed25519, KeyAgreementAlgorithm.X25519):
                    ConvertEd25519PrivateKey(sourcePrivateKey, destinationPrivateKey);
                    return;
                default:
                    throw new ArgumentException(
                        "The requested private-key conversion is unsupported.",
                        nameof(destinationAlgorithm));
            }
        }

        private static void ValidatePrivateKey(KeyAgreementAlgorithm algorithm, ReadOnlySpan<byte> value)
        {
            ValidateLength(algorithm, value, GetPrivateKeySize(algorithm), nameof(value));
        }

        private static void ValidatePublicKey(KeyAgreementAlgorithm algorithm, ReadOnlySpan<byte> value)
        {
            ValidateLength(algorithm, value, GetPublicKeySize(algorithm), nameof(value));
        }

        private static void ValidatePrivateKeyDestination(KeyAgreementAlgorithm algorithm, Span<byte> destination)
        {
            ValidateLength(algorithm, destination, GetPrivateKeySize(algorithm), nameof(destination));
        }

        private static void ValidatePublicKeyDestination(KeyAgreementAlgorithm algorithm, Span<byte> destination)
        {
            ValidateLength(algorithm, destination, GetPublicKeySize(algorithm), nameof(destination));
        }

        private static void ValidateSharedSecretDestination(KeyAgreementAlgorithm algorithm, Span<byte> destination)
        {
            ValidateLength(algorithm, destination, GetPublicKeySize(algorithm), nameof(destination));
        }

        private static void ValidateLength(
            KeyAgreementAlgorithm algorithm,
            ReadOnlySpan<byte> value,
            int expectedLength,
            string parameterName)
        {
            if (value.Length != expectedLength)
            {
                throw new ArgumentException($"{algorithm} keys must contain {expectedLength} bytes.", parameterName);
            }
        }

        private static void ConvertEd25519PrivateKey(ReadOnlySpan<byte> sourcePrivateKey, Span<byte> destinationPrivateKey)
        {
            var hash = SHA512.HashData(sourcePrivateKey);

            try
            {
                hash[0] &= 248;
                hash[31] &= 127;
                hash[31] |= 64;
                hash.AsSpan(0, 32).CopyTo(destinationPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
            }
        }
    }
}
