using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides a stateful AES-CTR stream transform with a 128-bit big-endian counter.
    /// </summary>
    public sealed class AesCtrStreamCipher : IDisposable
    {
        private readonly Aes aes;
        private readonly ICryptoTransform encryptor;
        private readonly byte[] counter;
        private readonly byte[] streamBlock = new byte[16];
        private int streamOffset = 16;
        private bool disposed;
        private bool exhausted;

        /// <summary>
        /// Initializes a new instance of the <see cref="AesCtrStreamCipher" /> class.
        /// </summary>
        /// <param name="key">The 16-, 24-, or 32-byte AES key.</param>
        /// <param name="initialCounter">The 16-byte initial big-endian counter.</param>
        public AesCtrStreamCipher(ReadOnlySpan<byte> key, ReadOnlySpan<byte> initialCounter)
        {
            if (key.Length is not 16 and not 24 and not 32)
            {
                throw new ArgumentException("AES keys must contain 16, 24, or 32 bytes.", nameof(key));
            }

            if (initialCounter.Length != 16)
            {
                throw new ArgumentException("AES-CTR requires a 16-byte initial counter.", nameof(initialCounter));
            }

            var keyCopy = key.ToArray();
            this.counter = initialCounter.ToArray();

            try
            {
                this.aes = Aes.Create();
                this.aes.Mode = CipherMode.ECB;
                this.aes.Padding = PaddingMode.None;
                this.aes.Key = keyCopy;
                this.encryptor = this.aes.CreateEncryptor();
            }
            catch
            {
                CryptographicOperations.ZeroMemory(this.counter);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyCopy);
            }
        }

        /// <summary>
        /// Applies the AES-CTR keystream to <paramref name="data" /> in place.
        /// </summary>
        /// <param name="data">The data to transform in place.</param>
        public void Transform(Span<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            foreach (ref var value in data)
            {
                if (this.streamOffset == this.streamBlock.Length)
                {
                    if (this.exhausted)
                    {
                        throw new CryptographicException(
                            "AES-CTR cannot reuse a counter after it is exhausted.");
                    }

                    this.encryptor.TransformBlock(this.counter, 0, this.counter.Length, this.streamBlock, 0);
                    this.exhausted = IsMaximumCounter(this.counter);
                    IncrementCounter(this.counter);
                    this.streamOffset = 0;
                }

                value ^= this.streamBlock[this.streamOffset++];
            }
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            this.encryptor.Dispose();
            this.aes.Dispose();
            CryptographicOperations.ZeroMemory(this.counter);
            CryptographicOperations.ZeroMemory(this.streamBlock);
            this.streamOffset = this.streamBlock.Length;
            this.disposed = true;
        }

        private static bool IsMaximumCounter(ReadOnlySpan<byte> counter)
        {
            foreach (var value in counter)
            {
                if (value != byte.MaxValue)
                {
                    return false;
                }
            }

            return true;
        }

        private static void IncrementCounter(Span<byte> counter)
        {
            for (var index = counter.Length - 1; index >= 0; index--)
            {
                counter[index]++;
                if (counter[index] != 0)
                {
                    return;
                }
            }
        }
    }
}
