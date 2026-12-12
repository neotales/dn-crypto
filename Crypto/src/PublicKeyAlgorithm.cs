namespace Neotales.Crypto
{

    /// <summary>
    /// Identifies a public-key algorithm supported by <see cref="PublicKeyPem"/>.
    /// </summary>
    public enum PublicKeyAlgorithm
    {
        /// <summary>RSA public keys.</summary>
        Rsa,

        /// <summary>NIST P-256 ECDSA public keys.</summary>
        Ecdsa,

        /// <summary>RFC 8410 Ed25519 public keys.</summary>
        Ed25519,
    }
}
