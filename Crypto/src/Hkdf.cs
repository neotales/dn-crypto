using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Derives key material with the BCL HMAC-based extract-and-expand function.
    /// </summary>
    public static class Hkdf
    {
        /// <summary>
        /// Derives a key using the specified hash algorithm.
        /// </summary>
        /// <param name="hashAlgorithm">The hash algorithm used by HKDF.</param>
        /// <param name="inputKeyMaterial">The input key material.</param>
        /// <param name="salt">The optional extract salt.</param>
        /// <param name="info">The optional expand context.</param>
        /// <param name="outputLength">The requested key length in bytes.</param>
        /// <returns>The derived key material.</returns>
        public static byte[] DeriveKey(
            HashAlgorithmName hashAlgorithm,
            byte[] inputKeyMaterial,
            byte[]? salt,
            byte[]? info,
            int outputLength)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(outputLength, 1);

            ArgumentNullException.ThrowIfNull(inputKeyMaterial);
            return HKDF.DeriveKey(hashAlgorithm, inputKeyMaterial, outputLength, salt, info);
        }

        /// <summary>
        /// Derives a key into a caller-provided buffer.
        /// </summary>
        /// <param name="hashAlgorithm">The hash algorithm used by HKDF.</param>
        /// <param name="inputKeyMaterial">The input key material.</param>
        /// <param name="output">The destination for derived key material.</param>
        /// <param name="salt">The optional extract salt.</param>
        /// <param name="info">The optional expand context.</param>
        public static void DeriveKey(
            HashAlgorithmName hashAlgorithm,
            ReadOnlySpan<byte> inputKeyMaterial,
            Span<byte> output,
            ReadOnlySpan<byte> salt = default,
            ReadOnlySpan<byte> info = default)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(output.Length, 1);

            HKDF.DeriveKey(hashAlgorithm, inputKeyMaterial, output, salt, info);
        }
    }
}
