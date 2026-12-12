using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>An ECDSA certificate signer with an explicit hash.</summary>
    /// <remarks>The wrapped key remains caller-owned, including after this signer is disposed.</remarks>
    public sealed class ECDsaCertificateSigner : ICertificateSigner
    {
        private readonly ECDsa key;
        private readonly HashAlgorithmName hash;
        private readonly string oid;
        private bool disposed;

        /// <summary>Initializes a new instance of the <see cref="ECDsaCertificateSigner"/> class.</summary>
        /// <param name="key">The caller-owned ECDSA key.</param>
        /// <param name="hashAlgorithm">The signature hash.</param>
        public ECDsaCertificateSigner(ECDsa key, HashAlgorithmName hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(key);
            this.key = key;
            this.hash = hashAlgorithm;
            var identifier = X509SignatureGenerator.CreateForECDsa(key).GetSignatureAlgorithmIdentifier(hashAlgorithm);
            var reader = new System.Formats.Asn1.AsnReader(identifier, System.Formats.Asn1.AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            this.oid = sequence.ReadObjectIdentifier();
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
        public byte[]? SignatureAlgorithmParameters => null;

        /// <summary>Gets the caller-owned key for the BCL generator.</summary>
        internal ECDsa Key => this.key;

        /// <summary>Gets the configured hash.</summary>
        internal HashAlgorithmName Hash => this.hash;

        /// <inheritdoc/>
        public byte[] SignData(ReadOnlySpan<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            return this.key.SignData(data, this.hash, DSASignatureFormat.Rfc3279DerSequence);
        }

        /// <summary>Disposes this signer without disposing the wrapped key.</summary>
        public void Dispose() => this.disposed = true;
    }
}
