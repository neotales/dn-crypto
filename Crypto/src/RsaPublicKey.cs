using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates RSA public keys for PEM-based interoperability.
    /// </summary>
    public static class RsaPublicKey
    {
        /// <summary>
        /// Imports an RSA SubjectPublicKeyInfo PEM document.
        /// </summary>
        /// <remarks>
        /// The returned key belongs to the caller and must be disposed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PUBLIC KEY</c> label.</param>
        /// <returns>A new <see cref="RSA"/> holding the imported key, which the caller disposes.</returns>
        public static RSA ImportPublicKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var der = PemCodec.DecodeDer(pem, "PUBLIC KEY");
            var key = RSA.Create();

            try
            {
                key.ImportSubjectPublicKeyInfo(der, out var bytesRead);

                if (bytesRead != der.Length)
                {
                    throw new ArgumentException("RSA SubjectPublicKeyInfo contains trailing data.", nameof(pem));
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
        /// Generates a SubjectPublicKeyInfo RSA public-key PEM document.
        /// </summary>
        /// <param name="keySizeInBits">The RSA key size in bits.</param>
        /// <returns>A SubjectPublicKeyInfo RSA public-key PEM document.</returns>
        public static string GeneratePublicKeyPem(int keySizeInBits = 2048)
        {
            if (keySizeInBits < 2048)
            {
                throw new ArgumentOutOfRangeException(nameof(keySizeInBits), "RSA keys must be at least 2048 bits.");
            }

            using var key = RSA.Create(keySizeInBits);
            return key.ExportSubjectPublicKeyInfoPem();
        }
    }
}
