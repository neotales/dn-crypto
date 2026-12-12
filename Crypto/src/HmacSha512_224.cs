namespace Neotales.Crypto
{

    /// <summary>
    /// Computes HMAC-SHA-512/224 with streaming input support.
    /// </summary>
    public sealed class HmacSha512_224 : HmacSha512Truncated
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="HmacSha512_224"/> class.
        /// </summary>
        /// <param name="key">The authentication key.</param>
        public HmacSha512_224(ReadOnlySpan<byte> key)
            : base(key, static () => new Sha512_224())
        {
        }
    }
}
