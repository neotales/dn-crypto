namespace Neotales.Crypto
{

    /// <summary>
    /// Computes SHA-512/256 as specified by FIPS 180-4.
    /// </summary>
    public sealed class Sha512_256 : Sha512Truncated
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="Sha512_256"/> class.
        /// </summary>
        public Sha512_256()
            : base(InitialState, 32)
        {
        }

        /// <summary>
        /// Computes a SHA-512/256 digest for the supplied data.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <returns>The 32 byte truncated digest, in a new array.</returns>
        public static byte[] HashData(ReadOnlySpan<byte> source)
        {
            using var hash = new Sha512_256();
            var output = new byte[32];
            hash.TryComputeHash(source, output, out _);
            return output;
        }

        /// <summary>
        /// Computes a SHA-512/256 digest into a caller-provided buffer.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <param name="destination">A span of at least the digest length to write the digest into.</param>
        /// <param name="bytesWritten">Receives the number of bytes written.</param>
        /// <returns><see langword="true"/> when <paramref name="destination"/> was large enough; <see langword="false"/> otherwise.</returns>
        public static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
        {
            using var hash = new Sha512_256();
            return hash.TryComputeHash(source, destination, out bytesWritten);
        }

        private static ReadOnlySpan<ulong> InitialState =>
        [
            0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
            0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
        ];
    }
}
