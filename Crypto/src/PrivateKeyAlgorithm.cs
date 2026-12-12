namespace Neotales.Crypto
{

    /// <summary>
    /// Identifies a private-key algorithm supported by <see cref="PrivateKeyPem"/>.
    /// </summary>
    public enum PrivateKeyAlgorithm
    {
        /// <summary>RSA private keys.</summary>
        Rsa,

        /// <summary>NIST P-256 ECDSA private keys.</summary>
        Ecdsa,

        /// <summary>RFC 8410 Ed25519 private-key seeds.</summary>
        Ed25519,
    }
}
