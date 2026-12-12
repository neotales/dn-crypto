namespace Neotales.Crypto
{

    /// <summary>
    /// Computes SHA-512/224 as specified by FIPS 180-4.
    /// </summary>
    public sealed class Sha512_224 : Sha512Truncated
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="Sha512_224"/> class.
        /// </summary>
        public Sha512_224()
            : base(InitialState, 28)
        {
        }

        /// <summary>
        /// Computes a SHA-512/224 digest for the supplied data.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <returns>The 28 byte truncated digest, in a new array.</returns>
        public static byte[] HashData(ReadOnlySpan<byte> source)
        {
            using var hash = new Sha512_224();
            var output = new byte[28];
            hash.TryComputeHash(source, output, out _);
            return output;
        }

        /// <summary>
        /// Computes a SHA-512/224 digest into a caller-provided buffer.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <param name="destination">A span of at least the digest length to write the digest into.</param>
        /// <param name="bytesWritten">Receives the number of bytes written.</param>
        /// <returns><see langword="true"/> when <paramref name="destination"/> was large enough; <see langword="false"/> otherwise.</returns>
        public static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
        {
            using var hash = new Sha512_224();
            return hash.TryComputeHash(source, destination, out bytesWritten);
        }

        private static ReadOnlySpan<ulong> InitialState =>
        [
            0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
            0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1,
        ];
    }
}
