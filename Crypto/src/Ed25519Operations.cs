using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides internal RFC 8032 Ed25519 signing primitives.
    /// </summary>
    /// <remarks>
    /// Public API exposure follows complete interoperable vector and misuse review.
    /// </remarks>
    internal static class Ed25519Operations
    {
        private static readonly Ed25519Point basePoint = DecodeBasePoint();

        /// <summary>
        /// Derives a public key from a 32-byte Ed25519 seed.
        /// </summary>
        /// <param name="seed">The 32 byte seed, which is the Ed25519 private key.</param>
        /// <param name="publicKey">A span of 32 bytes to write the public key into.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
        {
            if (seed.Length != 32)
            {
                throw new ArgumentException("An Ed25519 seed requires 32 bytes.", nameof(seed));
            }

            if (publicKey.Length != 32)
            {
                throw new ArgumentException("An Ed25519 public key requires 32 bytes.", nameof(publicKey));
            }

            var hash = SHA512.HashData(seed);

            try
            {
                Clamp(hash.AsSpan(0, 32));
                Ed25519Point.Multiply(basePoint, hash.AsSpan(0, 32)).Encode(publicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
            }
        }

        /// <summary>
        /// Creates an RFC 8032 Ed25519 signature using a 32-byte seed.
        /// </summary>
        /// <param name="message">The message that was signed.</param>
        /// <param name="seed">The 32 byte seed, which is the Ed25519 private key.</param>
        /// <param name="signature">A span of 64 bytes to write the signature into.</param>
        public static void Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed, Span<byte> signature)
        {
            if (seed.Length != 32)
            {
                throw new ArgumentException("An Ed25519 seed requires 32 bytes.", nameof(seed));
            }

            if (signature.Length != 64)
            {
                throw new ArgumentException("An Ed25519 signature requires 64 bytes.", nameof(signature));
            }

            var hash = SHA512.HashData(seed);
            Span<byte> publicKey = stackalloc byte[32];
            Span<byte> wide = stackalloc byte[64];
            Span<byte> nonceEncoded = stackalloc byte[32];
            var privateScalar = default(Ed25519Scalar);
            var nonce = default(Ed25519Scalar);
            var challenge = default(Ed25519Scalar);

            try
            {
                Clamp(hash.AsSpan(0, 32));
                privateScalar = Ed25519Scalar.Reduce(hash.AsSpan(0, 32));
                Ed25519Point.Multiply(basePoint, hash.AsSpan(0, 32)).Encode(publicKey);

                ComputeHash(hash.AsSpan(32, 32), message, wide);
                nonce = Ed25519Scalar.ReduceWide(wide);
                nonce.Encode(nonceEncoded);
                Ed25519Point.Multiply(basePoint, nonceEncoded).Encode(signature.Slice(0, 32));

                ComputeHash(signature.Slice(0, 32), publicKey, message, wide);
                challenge = Ed25519Scalar.ReduceWide(wide);
                Ed25519Scalar.MultiplyAdd(challenge, privateScalar, nonce)
                    .Encode(signature.Slice(32, 32));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
                CryptographicOperations.ZeroMemory(publicKey);
                CryptographicOperations.ZeroMemory(wide);
                CryptographicOperations.ZeroMemory(nonceEncoded);
                privateScalar.Clear();
                nonce.Clear();
                challenge.Clear();
            }
        }

        /// <summary>
        /// Verifies an RFC 8032 Ed25519 signature with strict point and scalar decoding.
        /// </summary>
        /// <param name="message">The message that was signed.</param>
        /// <param name="publicKey">The 32 byte public key.</param>
        /// <param name="signature">The 64 byte signature to check.</param>
        /// <returns><see langword="true"/> when the signature is valid; <see langword="false"/> otherwise, including for a signature of the wrong length.</returns>
        public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature)
        {
            if (publicKey.Length != 32 || signature.Length != 64 ||
                !Ed25519Point.TryDecode(publicKey, out var publicPoint) ||
                !Ed25519Point.TryDecode(signature.Slice(0, 32), out var noncePoint) ||
                !Ed25519Scalar.TryDecodeCanonical(signature.Slice(32, 32), out var response))
            {
                return false;
            }

            if (publicPoint.IsSmallOrder() || noncePoint.IsSmallOrder())
            {
                return false;
            }

            Span<byte> hash = stackalloc byte[64];
            Span<byte> left = stackalloc byte[32];
            Span<byte> right = stackalloc byte[32];
            Span<byte> challengeEncoded = stackalloc byte[32];

            try
            {
                ComputeHash(signature.Slice(0, 32), publicKey, message, hash);
                var challenge = Ed25519Scalar.ReduceWide(hash);
                Span<byte> responseEncoded = stackalloc byte[32];
                response.Encode(responseEncoded);
                challenge.Encode(challengeEncoded);
                Ed25519Point.Multiply(basePoint, responseEncoded).Encode(left);
                Ed25519Point.Add(noncePoint, Ed25519Point.Multiply(publicPoint, challengeEncoded)).Encode(right);
                return CryptographicOperations.FixedTimeEquals(left, right);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
                CryptographicOperations.ZeroMemory(left);
                CryptographicOperations.ZeroMemory(right);
                CryptographicOperations.ZeroMemory(challengeEncoded);
            }
        }

        private static Ed25519Point DecodeBasePoint()
        {
            var encoded = Convert.FromHexString(
                "5866666666666666666666666666666666666666666666666666666666666666");

            if (!Ed25519Point.TryDecode(encoded, out var point))
            {
                throw new CryptographicException("The Ed25519 base point is invalid.");
            }

            return point;
        }

        private static void Clamp(Span<byte> scalar)
        {
            scalar[0] &= 248;
            scalar[31] &= 63;
            scalar[31] |= 64;
        }

        private static void ComputeHash(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, Span<byte> destination)
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            hash.AppendData(first);
            hash.AppendData(second);
            hash.GetHashAndReset(destination);
        }

        private static void ComputeHash(
            ReadOnlySpan<byte> first,
            ReadOnlySpan<byte> second,
            ReadOnlySpan<byte> third,
            Span<byte> destination)
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            hash.AppendData(first);
            hash.AppendData(second);
            hash.AppendData(third);
            hash.GetHashAndReset(destination);
        }
    }
}
