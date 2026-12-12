namespace Neotales.Crypto
{

    /// <summary>
    /// Computes HMAC-SHA-512/256 with streaming input support.
    /// </summary>
    public sealed class HmacSha512_256 : HmacSha512Truncated
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="HmacSha512_256"/> class.
        /// </summary>
        /// <param name="key">The authentication key.</param>
        public HmacSha512_256(ReadOnlySpan<byte> key)
            : base(key, static () => new Sha512_256())
        {
        }
    }
}
