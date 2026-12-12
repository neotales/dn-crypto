using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Computes HMAC-SHA3-224 with streaming input support.
    /// </summary>
    public sealed class HmacSha3_224 : KeyedHashAlgorithm
    {
        private const int BlockSize = 144;

        private readonly byte[] innerPad = new byte[BlockSize];
        private readonly byte[] outerPad = new byte[BlockSize];

        private Sha3_224? inner;

        /// <summary>
        /// Initializes a new instance of the <see cref="HmacSha3_224"/> class.
        /// </summary>
        /// <param name="key">The authentication key.</param>
        public HmacSha3_224(ReadOnlySpan<byte> key)
        {
            this.HashSizeValue = 224;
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
                var hashedKey = Sha3_224.HashData(this.KeyValue);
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
            this.inner = new Sha3_224();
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
                using var outer = new Sha3_224();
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
