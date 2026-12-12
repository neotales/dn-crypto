using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// The .NET ML-DSA X.509 APIs are experimental; confine the suppression to this adapter.
#pragma warning disable SYSLIB5006
namespace Neotales.Crypto.X509
{
    /// <summary>An ML-DSA certificate signer.</summary>
    /// <remarks>The wrapped key remains caller-owned, including after this signer is disposed.</remarks>
    public sealed class MLDsaCertificateSigner : ICertificateSigner
    {
        private readonly MLDsa key;
        private bool disposed;

        /// <summary>Initializes a new instance of the <see cref="MLDsaCertificateSigner"/> class.</summary>
        /// <param name="key">The caller-owned ML-DSA key.</param>
        /// <exception cref="PlatformNotSupportedException">ML-DSA is unavailable on this platform.</exception>
        public MLDsaCertificateSigner(MLDsa key)
        {
            if (!MLDsa.IsSupported)
                throw new PlatformNotSupportedException("ML-DSA is not supported on this platform.");
            ArgumentNullException.ThrowIfNull(key);
            this.key = key;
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
        public Oid SignatureAlgorithmOid => new(this.PublicKey.Oid.Value!);

        /// <inheritdoc/>
        public byte[]? SignatureAlgorithmParameters => null;

        /// <summary>Gets the caller-owned key for the BCL generator.</summary>
        internal MLDsa Key => this.key;

        /// <inheritdoc/>
        public byte[] SignData(ReadOnlySpan<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            var signature = new byte[this.key.Algorithm.SignatureSizeInBytes];
            this.key.SignData(data, signature, ReadOnlySpan<byte>.Empty);
            return signature;
        }

        /// <summary>Disposes this signer without disposing the wrapped key.</summary>
        public void Dispose() => this.disposed = true;
    }
}
#pragma warning restore SYSLIB5006
