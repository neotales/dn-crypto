using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>Signs certificate data with an algorithm-specific private key.</summary>
    /// <remarks>Implementations hash the supplied data as required by their algorithm, matching X509SignatureGenerator.SignData. A null parameter value means absent ASN.1 parameters.</remarks>
    public interface ICertificateSigner : IDisposable
    {
        /// <summary>Gets the corresponding public key.</summary>
        PublicKey PublicKey
        {
            get;
        }

        /// <summary>Gets the signature algorithm object identifier.</summary>
        Oid SignatureAlgorithmOid
        {
            get;
        }

        /// <summary>Gets DER-encoded algorithm parameters, or null when absent.</summary>
        byte[]? SignatureAlgorithmParameters
        {
            get;
        }

        /// <summary>Signs the input data, applying algorithm-specific hashing internally.</summary>
        /// <param name="data">The data supplied by the certificate request pipeline.</param>
        /// <returns>The X.509 encoded signature.</returns>
        byte[] SignData(ReadOnlySpan<byte> data);
    }
}
