using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Generates and imports RFC 8410 Ed25519 SubjectPublicKeyInfo PEM documents.
    /// </summary>
    public static class Ed25519PublicKey
    {
        /// <summary>Gets the Ed25519 public-key size in bytes.</summary>
        public const int PublicKeySizeInBytes = 32;

        private const string Ed25519ObjectIdentifier = "1.3.101.112";

        /// <summary>
        /// Imports an RFC 8410 Ed25519 public-key PEM document.
        /// </summary>
        /// <remarks>
        /// The returned public key belongs to the caller. It contains the raw
        /// 32-byte RFC 8032 compressed point.
        /// </remarks>
        /// <param name="pem">The PEM text, with a <c>PUBLIC KEY</c> label.</param>
        /// <returns>The 32 byte raw public key, in a new array.</returns>
        public static byte[] ImportPublicKeyPem(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var encoded = PemCodec.DecodeDer(pem, "PUBLIC KEY");
            byte[]? publicKey = null;

            try
            {
                var reader = new AsnReader(encoded, AsnEncodingRules.DER);
                var subjectPublicKeyInfo = reader.ReadSequence();
                var algorithm = subjectPublicKeyInfo.ReadSequence();

                if (algorithm.ReadObjectIdentifier() != Ed25519ObjectIdentifier)
                {
                    throw new ArgumentException("SubjectPublicKeyInfo key algorithm must be Ed25519.", nameof(pem));
                }

                algorithm.ThrowIfNotEmpty();
                publicKey = [.. subjectPublicKeyInfo.ReadBitString(out var unusedBitCount)];
                subjectPublicKeyInfo.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();

                if (unusedBitCount != 0 || publicKey.Length != PublicKeySizeInBytes)
                {
                    throw new ArgumentException("Ed25519 SubjectPublicKeyInfo must contain a 32-byte key.", nameof(pem));
                }

                if (!Ed25519Point.TryDecode(publicKey, out var point) || point.IsSmallOrder())
                {
                    throw new ArgumentException("Ed25519 SubjectPublicKeyInfo contains an invalid public key.", nameof(pem));
                }

                return publicKey;
            }
            catch (AsnContentException exception)
            {
                CryptographicOperations.ZeroMemory(publicKey);
                throw new ArgumentException("Ed25519 SubjectPublicKeyInfo is malformed.", nameof(pem), exception);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(publicKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
            }
        }

        /// <summary>
        /// Generates a random Ed25519 public-key PEM document.
        /// </summary>
        /// <remarks>
        /// The private seed used to derive the public key is cleared before return.
        /// Use <see cref="Ed25519PrivateKey.GeneratePrivateKeyPem"/> when the key
        /// pair must be retained.
        /// </remarks>
        /// <returns>A newly generated key pair as PEM text. The private key is discarded when this member returns, so the result is a public key to publish and not a key anyone can sign with.</returns>
        public static string GeneratePublicKeyPem()
        {
            var privateKey = new byte[DigitalSignature.GetPrivateKeySize(
                DigitalSignatureAlgorithm.Ed25519)];

            try
            {
                DigitalSignature.GeneratePrivateKey(DigitalSignatureAlgorithm.Ed25519, privateKey);
                return GeneratePublicKeyPem(privateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKey);
            }
        }

        /// <summary>
        /// Derives and encodes an Ed25519 public key from a private seed.
        /// </summary>
        /// <param name="privateKey">The 32-byte Ed25519 private seed.</param>
        /// <returns>An RFC 8410 Ed25519 public-key PEM document.</returns>
        public static string GeneratePublicKeyPem(ReadOnlySpan<byte> privateKey)
        {
            var publicKey = new byte[PublicKeySizeInBytes];

            try
            {
                DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, privateKey, publicKey);
                return ExportPublicKeyPem(publicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(publicKey);
            }
        }

        /// <summary>
        /// Encodes a raw Ed25519 public key as an RFC 8410 PEM document.
        /// </summary>
        /// <param name="publicKey">The 32 byte raw public key.</param>
        /// <returns>The PEM text, with a <c>PUBLIC KEY</c> label and forty-four base64 characters per line.</returns>
        public static string ExportPublicKeyPem(ReadOnlySpan<byte> publicKey)
        {
            if (publicKey.Length != PublicKeySizeInBytes)
            {
                throw new ArgumentException("An Ed25519 public key requires 32 bytes.", nameof(publicKey));
            }

            if (!Ed25519Point.TryDecode(publicKey, out var point) || point.IsSmallOrder())
            {
                throw new ArgumentException("The Ed25519 public key is invalid.", nameof(publicKey));
            }

            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.PushSequence();
            writer.WriteObjectIdentifier(Ed25519ObjectIdentifier);
            writer.PopSequence();
            writer.WriteBitString(publicKey);
            writer.PopSequence();
            var encoded = writer.Encode();

            try
            {
                return PemCodec.Encode("PUBLIC KEY", encoded);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
            }
        }
    }
}
