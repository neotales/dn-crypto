using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>Preserves a signer's configured hash when invoking a BCL generator.</summary>
    /// <param name="generator">The BCL generator.</param>
    /// <param name="hash">The signer's hash.</param>
    internal sealed class FixedHashGenerator(X509SignatureGenerator generator, HashAlgorithmName hash) : X509SignatureGenerator
    {
        /// <inheritdoc/>
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => generator.GetSignatureAlgorithmIdentifier(hash);

        /// <inheritdoc/>
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => generator.SignData(data, hash);

        /// <inheritdoc/>
        protected override PublicKey BuildPublicKey() => generator.PublicKey;
    }
}
