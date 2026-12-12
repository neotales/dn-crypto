namespace Neotales.Crypto
{

    /// <summary>Identifies an authenticated-encryption algorithm.</summary>
    public enum AeadAlgorithm
    {
        /// <summary>AES-GCM with a 128-bit authentication tag.</summary>
        AesGcm,

        /// <summary>ChaCha20-Poly1305 with a 128-bit authentication tag.</summary>
        ChaCha20Poly1305,

        /// <summary>XChaCha20-Poly1305 with a 192-bit nonce and 128-bit authentication tag.</summary>
        XChaCha20Poly1305,
    }
}
