namespace Neotales.Crypto
{

    /// <summary>
    /// Generates SubjectPublicKeyInfo PEM documents through a common algorithm selection API.
    /// </summary>
    public static class PublicKeyPem
    {
        /// <summary>
        /// Generates a public key using the default parameters for <paramref name="algorithm"/>.
        /// </summary>
        /// <param name="algorithm">The public-key algorithm to generate.</param>
        /// <returns>A SubjectPublicKeyInfo PEM document.</returns>
        public static string Generate(PublicKeyAlgorithm algorithm)
        {
            return algorithm switch
            {
                PublicKeyAlgorithm.Rsa => RsaPublicKey.GeneratePublicKeyPem(),
                PublicKeyAlgorithm.Ecdsa => EcdsaPublicKey.GeneratePublicKeyPem(),
                PublicKeyAlgorithm.Ed25519 => Ed25519PublicKey.GeneratePublicKeyPem(),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
            };
        }
    }
}
