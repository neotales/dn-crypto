using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates ECDSA public keys for PEM-based interoperability.
    /// </summary>
    public static class EcdsaPublicKey
    {
        /// <summary>
        /// Imports an ECDSA SubjectPublicKeyInfo PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PUBLIC KEY</c> label.</param>
        /// <returns>A new <see cref="ECDsa"/> holding the imported key, which the caller disposes.</returns>
        public static ECDsa ImportPublicKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "PUBLIC KEY");
            var key = ECDsa.Create();

            try
            {
                key.ImportSubjectPublicKeyInfo(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("ECDSA SubjectPublicKeyInfo contains trailing data.", nameof(pem));
                }

                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        /// <summary>
        /// Generates a SubjectPublicKeyInfo ECDSA public-key PEM document using NIST P-256.
        /// </summary>
        /// <returns>A SubjectPublicKeyInfo ECDSA public-key PEM document.</returns>
        public static string GeneratePublicKeyPem()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return key.ExportSubjectPublicKeyInfoPem();
        }
    }
}
