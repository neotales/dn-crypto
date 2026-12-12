using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates RSA private keys for PEM-based interoperability.
    /// </summary>
    public static class RsaPrivateKey
    {
        /// <summary>
        /// Imports a PKCS#1 RSA private-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>RSA PRIVATE KEY</c> label.</param>
        /// <returns>A new <see cref="RSA"/> holding the imported key, which the caller disposes.</returns>
        public static RSA ImportPrivateKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "RSA PRIVATE KEY");
            var key = RSA.Create();

            try
            {
                key.ImportRSAPrivateKey(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("PKCS#1 RSA private key contains trailing data.", nameof(pem));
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
        /// Imports a PKCS#8 RSA private-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PRIVATE KEY</c> label.</param>
        /// <returns>A new <see cref="RSA"/> holding the imported key, which the caller disposes.</returns>
        public static RSA ImportPkcs8PrivateKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "PRIVATE KEY");
            var key = RSA.Create();

            try
            {
                key.ImportPkcs8PrivateKey(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("PKCS#8 RSA private key contains trailing data.", nameof(pem));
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
        /// Generates a PKCS#1 RSA private-key PEM document.
        /// </summary>
        /// <param name="keySizeInBits">The RSA key size in bits.</param>
        /// <returns>A PKCS#1 RSA private-key PEM document.</returns>
        public static string GeneratePrivateKeyPem(int keySizeInBits = 4096)
        {
            if (keySizeInBits < 2048)
            {
                throw new ArgumentOutOfRangeException(nameof(keySizeInBits), "RSA keys must be at least 2048 bits.");
            }

            using var key = RSA.Create(keySizeInBits);
            return key.ExportRSAPrivateKeyPem();
        }
    }
}
