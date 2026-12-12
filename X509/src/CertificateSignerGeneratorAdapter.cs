using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>Adapts a parameterless signer to the X.509 request pipeline.</summary>
    /// <param name="signer">The caller-owned signer.</param>
    internal sealed class CertificateSignerGeneratorAdapter(ICertificateSigner signer) : X509SignatureGenerator
    {
        /// <inheritdoc/>
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            if (signer.SignatureAlgorithmParameters is not null)
                throw new NotSupportedException("Parameterized algorithms require a dedicated signature generator.");
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteObjectIdentifier(signer.SignatureAlgorithmOid.Value!);
            writer.PopSequence();
            return writer.Encode();
        }

        /// <inheritdoc/>
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => signer.SignData(data);

        /// <inheritdoc/>
        protected override PublicKey BuildPublicKey() => signer.PublicKey;
    }
}
