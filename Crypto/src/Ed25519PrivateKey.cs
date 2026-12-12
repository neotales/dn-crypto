using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates RFC 8410 Ed25519 private-key PEM documents.
    /// </summary>
    public static class Ed25519PrivateKey
    {
        /// <summary>Gets the Ed25519 private key seed size in bytes.</summary>
        public const int PrivateKeySeedSizeInBytes = 32;

        private const string Ed25519ObjectIdentifier = "1.3.101.112";

        /// <summary>
        /// Imports an RFC 8410 PKCS#8 Ed25519 private-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned seed belongs to the caller and must be cleared when no longer needed.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PRIVATE KEY</c> label.</param>
        /// <returns>The 32 byte seed, in a new array.</returns>
        public static byte[] ImportPrivateKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var encoded = PemCodec.DecodeDer(pem, "PRIVATE KEY");
            byte[]? privateKey = null;
            byte[]? seed = null;

            try
            {
                var reader = new AsnReader(encoded, AsnEncodingRules.DER);
                var privateKeyInfo = reader.ReadSequence();

                if (privateKeyInfo.ReadInteger() != 0)
                {
                    throw new ArgumentException("Ed25519 PKCS#8 version must be zero.", nameof(pem));
                }

                var algorithm = privateKeyInfo.ReadSequence();

                if (algorithm.ReadObjectIdentifier() != Ed25519ObjectIdentifier)
                {
                    throw new ArgumentException("PKCS#8 key algorithm must be Ed25519.", nameof(pem));
                }

                algorithm.ThrowIfNotEmpty();
                privateKey = privateKeyInfo.ReadOctetString();
                privateKeyInfo.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();

                var privateKeyReader = new AsnReader(privateKey, AsnEncodingRules.DER);
                seed = privateKeyReader.ReadOctetString();
                privateKeyReader.ThrowIfNotEmpty();

                if (seed.Length != PrivateKeySeedSizeInBytes)
                {
                    throw new ArgumentException("Ed25519 PKCS#8 private keys must contain a 32-byte seed.", nameof(pem));
                }

                return seed;
            }
            catch (AsnContentException exception)
            {
                CryptographicOperations.ZeroMemory(seed);
                throw new ArgumentException("Ed25519 PKCS#8 private key is malformed.", nameof(pem), exception);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(seed);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
                CryptographicOperations.ZeroMemory(privateKey);
            }
        }

        /// <summary>
        /// Generates a PKCS#8 Ed25519 private-key PEM document.
        /// </summary>
        /// <returns>A PKCS#8 Ed25519 private-key PEM document.</returns>
        public static string GeneratePrivateKeyPem()
        {
            var seed = RandomNumberGenerator.GetBytes(PrivateKeySeedSizeInBytes);
            var innerWriter = new AsnWriter(AsnEncodingRules.DER);
            innerWriter.WriteOctetString(seed);
            var innerKey = innerWriter.Encode();
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.WriteInteger(0);
            writer.PushSequence();
            writer.WriteObjectIdentifier(Ed25519ObjectIdentifier);
            writer.PopSequence();
            writer.WriteOctetString(innerKey);
            writer.PopSequence();
            var encoded = writer.Encode();

            try
            {
                return new string(PemEncoding.Write("PRIVATE KEY", encoded));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
                CryptographicOperations.ZeroMemory(innerKey);
                CryptographicOperations.ZeroMemory(encoded);
            }
        }
    }
}
