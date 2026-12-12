using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates legacy OpenSSL DSA private-key PEM for compatibility scenarios.
    /// </summary>
    public static class LegacyDsaPrivateKey
    {
        /// <summary>
        /// Generates a legacy <c>DSA PRIVATE KEY</c> PEM document.
        /// </summary>
        /// <param name="keySizeInBits">The DSA key size in bits.</param>
        /// <returns>A legacy DSA private-key PEM document.</returns>
        public static string GeneratePrivateKeyPem(int keySizeInBits = 2048)
        {
            using var key = DSA.Create(keySizeInBits);
            var parameters = key.ExportParameters(true);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteInteger(0);
            WritePositiveInteger(writer, parameters.P);
            WritePositiveInteger(writer, parameters.Q);
            WritePositiveInteger(writer, parameters.G);
            WritePositiveInteger(writer, parameters.Y);
            WritePositiveInteger(writer, parameters.X);
            writer.PopSequence();
            var encoded = writer.Encode();

            try
            {
                return new string(PemEncoding.Write("DSA PRIVATE KEY", encoded));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
                Clear(parameters.P);
                Clear(parameters.Q);
                Clear(parameters.G);
                Clear(parameters.Y);
                Clear(parameters.X);
            }
        }

        private static void WritePositiveInteger(AsnWriter writer, byte[]? value)
        {
            if (value is null || value.Length == 0)
            {
                throw new CryptographicException("The DSA private key is incomplete.");
            }

            if ((value[0] & 0x80) == 0)
            {
                writer.WriteInteger(value);
                return;
            }

            var positiveValue = new byte[value.Length + 1];

            try
            {
                value.CopyTo(positiveValue, 1);
                writer.WriteInteger(positiveValue);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(positiveValue);
            }
        }

        private static void Clear(byte[]? value)
        {
            if (value is not null)
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }
    }
}
