using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{

    /// <summary>
    /// Creates RFC 8410 Ed25519 signatures for X.509 certificate requests.
    /// </summary>
    /// <remarks>
    /// The generator owns a clone of the seed and clears it when disposed. Ed25519
    /// does not prehash certificate data; the requested hash algorithm is ignored.
    /// For fluent certificate creation, prefer <see cref="CertificateRequestBuilder.WithEd25519"/>.
    /// </remarks>
    public sealed class Ed25519X509SignatureGenerator : X509SignatureGenerator, IDisposable
    {
        private const string Ed25519Oid = "1.3.101.112";
        private static readonly byte[] signatureAlgorithmIdentifier =
            [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

        private readonly byte[] publicKey;
        private readonly Lock sync = new();
        private byte[]? privateKey;

        /// <summary>Initializes a new instance of the <see cref="Ed25519X509SignatureGenerator"/> class from a 32 byte Ed25519 private seed.</summary>
        /// <param name="privateKey">The 32 byte seed, which is copied and cleared when the generator is disposed.</param>
        /// <exception cref="ArgumentException">
        /// <paramref name="privateKey"/> is not 32 bytes.
        /// </exception>
        public Ed25519X509SignatureGenerator(ReadOnlySpan<byte> privateKey)
        {
            if (privateKey.Length != DigitalSignature.GetPrivateKeySize(
                DigitalSignatureAlgorithm.Ed25519))
            {
                throw new ArgumentException("An Ed25519 private key requires 32 bytes.", nameof(privateKey));
            }

            this.privateKey = privateKey.ToArray();
            this.publicKey = new byte[DigitalSignature.GetPublicKeySize(
                DigitalSignatureAlgorithm.Ed25519)];
            try
            {
                DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, this.privateKey, this.publicKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(this.privateKey);
                this.privateKey = null;
                throw;
            }
        }

        /// <inheritdoc />
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
        {
            this.ThrowIfDisposed();
            return [.. signatureAlgorithmIdentifier];
        }

        /// <inheritdoc />
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(data);

            lock (this.sync)
            {
                this.ThrowIfDisposed();
                var signature = new byte[DigitalSignature.GetSignatureSize(
                    DigitalSignatureAlgorithm.Ed25519)];
                DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, data, this.privateKey!, signature);
                return signature;
            }
        }

        /// <summary>
        /// Clears the copied private seed.
        /// </summary>
        public void Dispose()
        {
            lock (this.sync)
            {
                if (this.privateKey is not null)
                {
                    CryptographicOperations.ZeroMemory(this.privateKey);
                    this.privateKey = null;
                }
            }

            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Finalizes an instance of the <see cref="Ed25519X509SignatureGenerator"/> class.
        /// Wipes the private seed if dispose was skipped.
        /// </summary>
        ~Ed25519X509SignatureGenerator()
        {
            if (this.privateKey is not null)
            {
                CryptographicOperations.ZeroMemory(this.privateKey);
                this.privateKey = null;
            }
        }

        /// <inheritdoc />
        protected override PublicKey BuildPublicKey()
        {
            this.ThrowIfDisposed();
            return new PublicKey(new Oid(Ed25519Oid), null, new AsnEncodedData(this.publicKey));
        }

        private void ThrowIfDisposed()
        {
            ObjectDisposedException.ThrowIf(this.privateKey is null, this);
        }
    }
}
