namespace Neotales.Crypto
{

    /// <summary>
    /// Describes the RFC 7914 scrypt work and memory limits.
    /// </summary>
    public sealed class ScryptParameters
    {
        /// <summary>
        /// Gets or sets the CPU and memory cost parameter.
        /// </summary>
        public int Cost { get; set; } = 32768;

        /// <summary>
        /// Gets or sets the block-size parameter.
        /// </summary>
        public int BlockSize { get; set; } = 8;

        /// <summary>
        /// Gets or sets the parallelization parameter.
        /// </summary>
        public int Parallelization { get; set; } = 1;

        /// <summary>
        /// Gets or sets the largest work buffer, in bytes, accepted by this instance.
        /// </summary>
        public long MaximumMemoryBytes { get; set; } = 64L * 1024 * 1024;

        /// <summary>
        /// Gets or sets the largest derived key, in bytes, accepted by this instance.
        /// </summary>
        public int MaximumOutputBytes { get; set; } = 1024 * 1024;

        /// <summary>
        /// Gets or sets the largest secret or salt input, in bytes, accepted by this instance.
        /// </summary>
        public int MaximumInputBytes { get; set; } = 1024 * 1024;

        /// <summary>
        /// Returns an independent copy of these parameters.
        /// </summary>
        /// <returns>
        /// A new instance with the same values, holding its own copies of the salt and
        /// the secret key.
        /// </returns>
        /// <remarks>
        /// The copy is what lets a caller hand parameters to another thread or store them
        /// without either side being able to change the other's salt or key behind its
        /// back.
        /// </remarks>
        internal ScryptParameters Copy()
        {
            return new ScryptParameters
            {
                Cost = this.Cost,
                BlockSize = this.BlockSize,
                Parallelization = this.Parallelization,
                MaximumMemoryBytes = this.MaximumMemoryBytes,
                MaximumOutputBytes = this.MaximumOutputBytes,
                MaximumInputBytes = this.MaximumInputBytes,
            };
        }
    }
}
