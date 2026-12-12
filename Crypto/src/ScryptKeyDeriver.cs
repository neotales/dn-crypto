namespace Neotales.Crypto
{

    /// <summary>
    /// Derives keys with RFC 7914 scrypt.
    /// </summary>
    public sealed class ScryptKeyDeriver : IKeyDeriver
    {
        private readonly ScryptParameters parameters;

        /// <summary>
        /// Initializes a new instance of the <see cref="ScryptKeyDeriver"/> class.
        /// </summary>
        /// <param name="parameters">The scrypt work and memory limits.</param>
        public ScryptKeyDeriver(ScryptParameters parameters)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            this.parameters = parameters.Copy();
        }

        /// <inheritdoc/>
        public KeyDerivationAlgorithm Algorithm
        {
            get
            {
                return KeyDerivationAlgorithm.Scrypt;
            }
        }

        /// <inheritdoc/>
        public void DeriveKey(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            Span<byte> destination,
            CancellationToken cancellationToken = default)
        {
            Scrypt.DeriveKey(secret, salt, destination, this.parameters, cancellationToken);
        }
    }
}
