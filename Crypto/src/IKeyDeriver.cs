namespace Neotales.Crypto
{

    /// <summary>
    /// Derives key material from a secret and a salt.
    /// </summary>
    /// <remarks>
    /// Implementations must validate caller-controlled work factors before allocating memory and must
    /// clear temporary secret material before returning buffers to a pool.
    /// </remarks>
    public interface IKeyDeriver
    {
        /// <summary>
        /// Gets the algorithm used by this key deriver.
        /// </summary>
        KeyDerivationAlgorithm Algorithm
        {
            get;
        }

        /// <summary>
        /// Derives key material into <paramref name="destination"/>.
        /// </summary>
        /// <param name="secret">The secret from which to derive key material.</param>
        /// <param name="salt">The non-secret salt for the derivation.</param>
        /// <param name="destination">The destination for the derived key material.</param>
        /// <param name="cancellationToken">The token used to cancel an expensive derivation.</param>
        void DeriveKey(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            Span<byte> destination,
            CancellationToken cancellationToken = default);
    }
}
