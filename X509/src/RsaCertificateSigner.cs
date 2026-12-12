using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>An RSA certificate signer with an explicit hash and padding.</summary>
    /// <remarks>The wrapped RSA key remains caller-owned, including after this signer is disposed.</remarks>
    public sealed class RsaCertificateSigner : ICertificateSigner
    {
        private readonly RSA key;
        private readonly RSASignaturePadding padding;
        private readonly HashAlgorithmName hash;
        private readonly byte[]? parameters;
        private readonly string oid;
        private bool disposed;

        /// <summary>Initializes a new instance of the <see cref="RsaCertificateSigner"/> class.</summary>
        /// <param name="key">The caller-owned RSA key.</param>
        /// <param name="padding">The signature padding.</param>
        /// <param name="hashAlgorithm">The signature hash.</param>
        public RsaCertificateSigner(RSA key, RSASignaturePadding padding, HashAlgorithmName hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(padding);
            this.key = key;
            this.padding = padding;
            this.hash = hashAlgorithm;
            var identifier = X509SignatureGenerator.CreateForRSA(key, padding).GetSignatureAlgorithmIdentifier(hashAlgorithm);
            var reader = new AsnReader(identifier, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            this.oid = sequence.ReadObjectIdentifier();
            this.parameters = sequence.HasData ? sequence.ReadEncodedValue().ToArray() : null;
            sequence.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
        }

        /// <inheritdoc/>
        public PublicKey PublicKey
        {
            get
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                return new PublicKey(this.key);
            }
        }

        /// <inheritdoc/>
        public Oid SignatureAlgorithmOid => new(this.oid);

        /// <inheritdoc/>
        public byte[]? SignatureAlgorithmParameters => this.parameters?.ToArray();

        /// <summary>Gets the caller-owned key for the BCL generator.</summary>
        internal RSA Key => this.key;

        /// <summary>Gets the configured padding.</summary>
        internal RSASignaturePadding Padding => this.padding;

        /// <summary>Gets the configured hash.</summary>
        internal HashAlgorithmName Hash => this.hash;

        /// <inheritdoc/>
        public byte[] SignData(ReadOnlySpan<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            return this.key.SignData(data, this.hash, this.padding);
        }

        /// <summary>Disposes this signer without disposing the wrapped key.</summary>
        public void Dispose() => this.disposed = true;
    }
}
