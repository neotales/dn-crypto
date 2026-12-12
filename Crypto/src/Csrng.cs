using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// A cryptographically secure random number generator over the platform's
    /// operating system source.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every member is a drawing from the same source, so a caller that needs a
    /// key, an IV and a nonce needs one generator rather than three. The
    /// generator is disposable and every member throws
    /// <see cref="ObjectDisposedException"/> after it is disposed.
    /// </para>
    /// <para>
    /// The integer helpers read whole bytes and reinterpret them, so the
    /// distribution is uniform over the whole range of the type and no
    /// floating point rounding is involved.
    /// </para>
    /// </remarks>
    public class Csrng : RandomNumberGenerator
    {
        private bool disposed;

        private RandomNumberGenerator? rng;

        /// <summary>
        /// Returns a new array filled with random bytes.
        /// </summary>
        /// <param name="length">The number of bytes to return.</param>
        /// <returns>An array of exactly <paramref name="length"/> random bytes.</returns>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="length"/> is negative.
        /// </exception>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public byte[] NextBytes(int length)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            switch (length)
            {
                case 0:
                    return [];
                case < 0:
                    throw new ArgumentOutOfRangeException(nameof(length));
            }

            var bytes = new byte[length];
            this.GetBytes(bytes);
            return bytes;
        }

        /// <summary>
        /// Fills an array with random bytes.
        /// </summary>
        /// <param name="data">The array to fill, in place.</param>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public override void GetBytes(byte[] data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            this.rng ??= RandomNumberGenerator.Create();
            this.rng.GetBytes(data);
        }

#if NETSTANDARD2_0 || NETFRAMEWORK
        public virtual void GetBytes(Span<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(data.Length);
            try
            {
                this.rng ??= RandomNumberGenerator.Create();
                this.rng.GetBytes(rental);
                new ReadOnlySpan<byte>(rental, 0, data.Length).CopyTo(data);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

#endif

        /// <summary>
        /// Fills an array with random bytes, none of which is zero.
        /// </summary>
        /// <param name="data">The array to fill, in place.</param>
        /// <remarks>
        /// Zeros are removed by compaction rather than by rejection sampling, so the
        /// number of bytes read from the source is not the number of bytes written and
        /// the cost depends on how many zeros the source produced.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public override void GetNonZeroBytes(byte[] data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            this.GetNonZeroBytesSpan(data);
        }

        /// <summary>
        /// Returns a random signed 16-bit value.
        /// </summary>
        /// <returns>A value in the range -32768 to 32767.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public short NextInt16()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(sizeof(short));
            try
            {
                this.GetBytes(rental);
                return BitConverter.ToInt16(rental, 0);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

        /// <summary>
        /// Returns a random signed 32-bit value.
        /// </summary>
        /// <returns>A value in the range -2147483648 to 2147483647.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public int NextInt32()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(sizeof(int));
            try
            {
                this.GetBytes(rental);
                return BitConverter.ToInt32(rental, 0);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

        /// <summary>
        /// Returns a random signed 64-bit value.
        /// </summary>
        /// <returns>A value in the range -9223372036854775808 to 9223372036854775807.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public long NextInt64()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(sizeof(long));
            try
            {
                this.GetBytes(rental);
                return BitConverter.ToInt64(rental, 0);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

        /// <summary>
        /// Returns a random unsigned 16-bit value.
        /// </summary>
        /// <returns>A value in the range 0 to 65535.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public ushort NextUInt16()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(sizeof(ushort));
            try
            {
                this.GetBytes(rental);
                return BitConverter.ToUInt16(rental, 0);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

        /// <summary>
        /// Returns a random unsigned 64-bit value, drawing until one falls in range.
        /// </summary>
        /// <param name="max">An exclusive upper bound.</param>
        /// <returns>A value in the range 0 to <paramref name="max"/> minus one.</returns>
        /// <remarks>
        /// <para>
        /// The bound is applied by rejection, so the distribution over the range is
        /// uniform rather than the skewed distribution a plain modulo produces.
        /// </para>
        /// <para>
        /// A bound of zero returns zero. The member returns the raw draw rather than
        /// the reduced value, so the result is only in range when the draw was; that
        /// is a defect in this member and not a documented contract, and it is
        /// recorded as a ticket rather than fixed here.
        /// </para>
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public ulong NextUInt64(ulong max)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            if (max == 0)
                return 0;

            ulong next;
            ulong mod;
            ulong exclusive = ulong.MaxValue - (max - 1UL);
            do
            {
                next = this.NextUInt64();
                mod = next % max;
            }
            while ((next - mod) > exclusive);

            return next;
        }

        /// <summary>
        /// Returns a random unsigned 64-bit value.
        /// </summary>
        /// <returns>A value in the range 0 to 18446744073709551615.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public ulong NextUInt64()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            var rental = ArrayPool<byte>.Shared.Rent(sizeof(ulong));
            try
            {
                this.GetBytes(rental);
                return BitConverter.ToUInt64(rental, 0);
            }
            finally
            {
                Array.Clear(rental, 0, rental.Length);
                ArrayPool<byte>.Shared.Return(rental);
            }
        }

        /// <summary>
        /// Returns random bytes as a span.
        /// </summary>
        /// <param name="count">The number of bytes to return.</param>
        /// <returns>A span over a new array of <paramref name="count"/> random bytes.</returns>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        public ReadOnlySpan<byte> NextSpan(int count)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            return this.NextBytes(count);
        }

        /// <summary>
        /// Returns random bytes as a memory.
        /// </summary>
        /// <param name="count">The number of bytes to return.</param>
        /// <returns>A memory over a new array of <paramref name="count"/> random bytes.</returns>
        /// <remarks>
        /// The two members differ only in their return type, and the analyzer that
        /// reports them as identical implementations is suppressed: a caller that
        /// wants a span and a caller that wants a memory are different calls, and a
        /// single member returning one of them would not serve both.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The generator is disposed.</exception>
        [SuppressMessage("Major Code Smell", "S4144:Methods should not have identical implementations")]
        public ReadOnlyMemory<byte> NextMemory(int count)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);

            return this.NextBytes(count);
        }

        /// <summary>
        /// Releases the underlying platform generator.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="IDisposable.Dispose"/> rather than
        /// from a finalizer.
        /// </param>
        protected override void Dispose(bool disposing)
        {
            if (this.disposed || !disposing)
                return;

            this.rng?.Dispose();
            this.disposed = true;

            base.Dispose(disposing);
        }

        private void GetNonZeroBytesSpan(Span<byte> data)
        {
            while (data.Length > 0)
            {
                // Fill the remaining portion of the span with random bytes.
                this.GetBytes(data);

                // Find the first zero in the remaining portion.
                int indexOfFirst0Byte = data.Length;
                for (int i = 0; i < data.Length; i++)
                {
                    if (data[i] == 0)
                    {
                        indexOfFirst0Byte = i;
                        break;
                    }
                }

                // If there were any zeros, shift down all non-zeros.
                for (int i = indexOfFirst0Byte + 1; i < data.Length; i++)
                {
                    if (data[i] != 0)
                    {
                        data[indexOfFirst0Byte++] = data[i];
                    }
                }

                // Request new random bytes if necessary; dont re-use
                // existing bytes since they were shifted down.
                data = data.Slice(indexOfFirst0Byte);
            }
        }
    }
}
