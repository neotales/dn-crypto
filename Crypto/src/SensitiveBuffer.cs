using System.Buffers;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Rents a temporary buffer and clears it before returning it to the shared pool.
    /// </summary>
    internal sealed class SensitiveBuffer : IDisposable
    {
        private byte[]? buffer;

        private SensitiveBuffer(byte[] buffer, int length)
        {
            this.buffer = buffer;
            this.Length = length;
        }

        /// <summary>Gets the requested usable buffer length.</summary>
        public int Length
        {
            get;
        }

        /// <summary>Gets the requested buffer region.</summary>
        public Span<byte> Span
        {
            get
            {
                ObjectDisposedException.ThrowIf(this.buffer is null, this);
                return this.buffer.AsSpan(0, this.Length);
            }
        }

        /// <summary>Rents a buffer with the requested usable length.</summary>
        /// <param name="length">The number of bytes to rent.</param>
        /// <returns>A buffer of exactly <paramref name="length"/> bytes, rented from the shared array pool. Dispose it to return it.</returns>
        public static SensitiveBuffer Rent(int length)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(length, 1);

            return new SensitiveBuffer(ArrayPool<byte>.Shared.Rent(length), length);
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            var rented = Interlocked.Exchange(ref this.buffer, null);
            if (rented is null)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(rented);
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
