using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides shared streaming HMAC support for SHA-512 truncated variants.
    /// </summary>
    public abstract class HmacSha512Truncated : KeyedHashAlgorithm
    {
        private const int BlockSize = 128;

        private readonly Func<Sha512Truncated> createHash;
        private readonly byte[] innerPad = new byte[BlockSize];
        private readonly byte[] outerPad = new byte[BlockSize];

        private Sha512Truncated? inner;

        /// <summary>
        /// Initializes a new instance of the <see cref="HmacSha512Truncated"/> class.
        ///
        /// Initializes a SHA-512 truncated HMAC algorithm.
        /// </summary>
        /// <param name="key">The authentication key.</param>
        /// <param name="createHash">Creates the underlying hash implementation.</param>
        protected HmacSha512Truncated(ReadOnlySpan<byte> key, Func<Sha512Truncated> createHash)
        {
            this.createHash = createHash ?? throw new ArgumentNullException(nameof(createHash));
            using var hash = this.createHash();
            this.HashSizeValue = hash.HashSize;
            this.KeyValue = key.ToArray();
            this.Initialize();
        }

        /// <inheritdoc />
        public override byte[] Key
        {
            get => base.Key;
            set
            {
                ArgumentNullException.ThrowIfNull(value);
                var previousKey = this.KeyValue;
                base.Key = value;
                CryptographicOperations.ZeroMemory(previousKey);
                this.Initialize();
            }
        }

        /// <inheritdoc />
        public override void Initialize()
        {
            this.inner?.Dispose();
            this.inner = null;
            CryptographicOperations.ZeroMemory(this.innerPad);
            CryptographicOperations.ZeroMemory(this.outerPad);

            Span<byte> keyBlock = stackalloc byte[BlockSize];
            if (this.KeyValue.Length > BlockSize)
            {
                using var hash = this.createHash();
                var hashedKey = hash.ComputeHash(this.KeyValue);
                try
                {
                    hashedKey.CopyTo(keyBlock);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(hashedKey);
                }
            }
            else
            {
                this.KeyValue.CopyTo(keyBlock);
            }

            for (var index = 0; index < BlockSize; index++)
            {
                this.innerPad[index] = (byte)(keyBlock[index] ^ 0x36);
                this.outerPad[index] = (byte)(keyBlock[index] ^ 0x5c);
            }

            CryptographicOperations.ZeroMemory(keyBlock);
            this.inner = this.createHash();
            this.inner.AppendData(this.innerPad);
        }

        /// <inheritdoc />
        protected override void HashCore(byte[] array, int ibStart, int cbSize)
        {
            this.inner!.AppendData(array.AsSpan(ibStart, cbSize));
        }

        /// <inheritdoc />
        protected override void HashCore(ReadOnlySpan<byte> source)
        {
            this.inner!.AppendData(source);
        }

        /// <inheritdoc />
        protected override byte[] HashFinal()
        {
            var innerHash = this.inner!.FinalizeData();
            try
            {
                using var outer = this.createHash();
                outer.AppendData(this.outerPad);
                outer.AppendData(innerHash);
                return outer.FinalizeData();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(innerHash);
            }
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                this.inner?.Dispose();
                CryptographicOperations.ZeroMemory(this.KeyValue);
                CryptographicOperations.ZeroMemory(this.innerPad);
                CryptographicOperations.ZeroMemory(this.outerPad);
            }

            base.Dispose(disposing);
        }
    }
}
