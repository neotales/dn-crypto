using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>An Ed25519 certificate signer backed by a copied private seed.</summary>
    /// <remarks>The caller retains its seed; the signer's copy is cleared on disposal.</remarks>
    public sealed class Ed25519CertificateSigner : ICertificateSigner
    {
        private readonly Ed25519X509SignatureGenerator generator;

        /// <summary>Initializes a new instance of the <see cref="Ed25519CertificateSigner"/> class.</summary>
        /// <param name="privateKey">A 32-byte private seed; copied by the signer.</param>
        public Ed25519CertificateSigner(ReadOnlySpan<byte> privateKey)
            => this.generator = new Ed25519X509SignatureGenerator(privateKey);

        /// <inheritdoc/>
        public PublicKey PublicKey => this.generator.PublicKey;

        /// <inheritdoc/>
        public Oid SignatureAlgorithmOid => new("1.3.101.112");

        /// <inheritdoc/>
        public byte[]? SignatureAlgorithmParameters => null;

        /// <inheritdoc/>
        public byte[] SignData(ReadOnlySpan<byte> data)
            => this.generator.SignData(data.ToArray(), HashAlgorithmName.SHA512);

        /// <summary>Clears the signer's private seed copy.</summary>
        public void Dispose() => this.generator.Dispose();
    }
}
