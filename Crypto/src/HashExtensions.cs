using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Shorthand for hashing a byte array with a named algorithm.
    /// </summary>
    public static class HashExtensions
    {
        /// <summary>
        /// Hashes a byte array.
        /// </summary>
        /// <param name="data">The bytes to hash. They are not modified.</param>
        /// <param name="name">The hash algorithm to use.</param>
        /// <returns>The digest bytes.</returns>
        public static byte[] HashData(this byte[] data, HashAlgorithmName name)
        {
            using var algo = name.CreateHashAlgorithm();
            return algo.ComputeHash(data);
        }

        // ReSharper disable once InconsistentNaming

        /// <summary>
        /// Hashes a byte array with SHA-256.
        /// </summary>
        /// <param name="data">The bytes to hash. They are not modified.</param>
        /// <returns>The 32 byte digest.</returns>
        public static byte[] HashSHA256(this byte[] data)
        {
            return SHA256.HashData(data);
        }
    }
}
