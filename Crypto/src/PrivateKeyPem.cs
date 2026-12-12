namespace Neotales.Crypto
{

    /// <summary>
    /// Generates PEM-encoded private keys through a common algorithm selection API.
    /// </summary>
    /// <remarks>
    /// The returned string contains private key material. The caller owns it and
    /// must avoid logging, retaining, or exposing it. Use algorithm-specific APIs
    /// when an RSA key size other than the default is required.
    /// </remarks>
    public static class PrivateKeyPem
    {
        /// <summary>
        /// Generates a private key using the default parameters for <paramref name="algorithm"/>.
        /// </summary>
        /// <param name="algorithm">The private-key algorithm to generate.</param>
        /// <returns>A PEM-encoded private key.</returns>
        public static string Generate(PrivateKeyAlgorithm algorithm)
        {
            return algorithm switch
            {
                PrivateKeyAlgorithm.Rsa => RsaPrivateKey.GeneratePrivateKeyPem(),
                PrivateKeyAlgorithm.Ecdsa => EcdsaPrivateKey.GeneratePrivateKeyPem(),
                PrivateKeyAlgorithm.Ed25519 => Ed25519PrivateKey.GeneratePrivateKeyPem(),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }
    }
}
