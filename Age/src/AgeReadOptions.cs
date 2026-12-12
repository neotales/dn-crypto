namespace Neotales.Age
{

    /// <summary>
    /// Bounds applied when parsing an age v1 header.
    /// </summary>
    public sealed class AgeReadOptions
    {
        /// <summary>
        /// Gets the bounds applied when a caller does not supply their own.
        /// </summary>
        public static AgeReadOptions Default { get; } = new();

        /// <summary>
        /// Gets the largest header, in bytes, that will be read.
        /// </summary>
        public int MaxHeaderBytes { get; init; } = 2 * 1024 * 1024;

        /// <summary>
        /// Gets the largest number of recipient stanzas that will be read.
        /// </summary>
        public int MaxStanzas { get; init; } = 1024;

        /// <summary>
        /// Gets the largest number of arguments a single recipient stanza may carry.
        /// </summary>
        public int MaxStanzaArguments { get; init; } = 128;

        /// <summary>
        /// Gets the largest recipient stanza body, in bytes, that will be assembled.
        /// </summary>
        public int MaxStanzaBodyBytes { get; init; } = 2 * 1024 * 1024;

        /// <summary>
        /// Gets the largest payload, in bytes, that will be read.
        /// </summary>
        public int MaxPayloadBytes { get; init; } = int.MaxValue;

        /// <summary>
        /// Refuses a bound that cannot describe a file at all.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">A bound is below its minimum.</exception>
        internal void Validate()
        {
            if (this.MaxHeaderBytes < 32 ||
                this.MaxStanzas < 1 ||
                this.MaxStanzaArguments < 0 ||
                this.MaxStanzaBodyBytes < 0 ||
                this.MaxPayloadBytes < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(AgeReadOptions));
            }
        }
    }
}
