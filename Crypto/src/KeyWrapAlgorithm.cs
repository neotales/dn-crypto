namespace Neotales.Crypto
{

    /// <summary>
    /// Identifies a key-wrap algorithm supported by <see cref="KeyWrap"/>.
    /// </summary>
    public enum KeyWrapAlgorithm
    {
        /// <summary>RFC 3394 AES Key Wrap.</summary>
        AesKeyWrap,

        /// <summary>RFC 5649 AES Key Wrap with Padding.</summary>
        AesKeyWrapWithPadding,
    }
}
