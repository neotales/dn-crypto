namespace Neotales.Crypto
{

    /// <summary>
    /// A contract for a cryptographically secure random
    /// number generator.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var rng = new Csrng();
    /// var bytes = rng.NextBytes(32);
    /// Assert.Equal(32, bytes.Length);
    /// </code>
    /// </example>
    /// </remarks>
    public interface ICsrng
    {
        /// <summary>
        /// Fills an array with random bytes.
        /// </summary>
        /// <param name="bytes">The array to fill.</param>
        void GetBytes(byte[] bytes);

        /// <summary>
        /// Fills a span with random bytes.
        /// </summary>
        /// <param name="bytes">The span to fill.</param>
        void GetBytes(Span<byte> bytes);

        /// <summary>
        /// Returns a new array of random bytes.
        /// </summary>
        /// <param name="length">The number of bytes to return.</param>
        /// <returns>An array of exactly <paramref name="length"/> random bytes.</returns>
        byte[] NextBytes(int length);

        /// <summary>
        /// Returns a random signed 16-bit value.
        /// </summary>
        /// <returns>A value in the range -32768 to 32767.</returns>
        short NextInt16();

        /// <summary>
        /// Returns a random signed 32-bit value.
        /// </summary>
        /// <returns>A value in the range -2147483648 to 2147483647.</returns>
        int NextInt32();

        /// <summary>
        /// Returns a random signed 64-bit value.
        /// </summary>
        /// <returns>A value in the range -9223372036854775808 to 9223372036854775807.</returns>
        long NextInt64();
    }
}
