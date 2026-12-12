using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates ECDSA private keys for PEM-based interoperability.
    /// </summary>
    public static class EcdsaPrivateKey
    {
        /// <summary>
        /// Imports an SEC 1 ECDSA private-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>EC PRIVATE KEY</c> label.</param>
        /// <returns>A new <see cref="ECDsa"/> holding the imported key, which the caller disposes.</returns>
        public static ECDsa ImportPrivateKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "EC PRIVATE KEY");
            var key = ECDsa.Create();

            try
            {
                key.ImportECPrivateKey(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("SEC 1 ECDSA private key contains trailing data.", nameof(pem));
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
        /// Imports a PKCS#8 ECDSA private-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PRIVATE KEY</c> label.</param>
        /// <returns>A new <see cref="ECDsa"/> holding the imported key, which the caller disposes.</returns>
        public static ECDsa ImportPkcs8PrivateKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "PRIVATE KEY");
            var key = ECDsa.Create();

            try
            {
                key.ImportPkcs8PrivateKey(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("PKCS#8 ECDSA private key contains trailing data.", nameof(pem));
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
        /// Generates an SEC 1 ECDSA private-key PEM document using NIST P-256.
        /// </summary>
        /// <returns>An SEC 1 ECDSA private-key PEM document.</returns>
        public static string GeneratePrivateKeyPem()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return key.ExportECPrivateKeyPem();
        }
    }
}
