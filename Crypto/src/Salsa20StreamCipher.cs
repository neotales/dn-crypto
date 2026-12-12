using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides a stateful Salsa20/20 stream transform.
    /// </summary>
    public sealed class Salsa20StreamCipher : IDisposable
    {
        private readonly uint[] state = new uint[16];
        private readonly byte[] block = new byte[64];
        private int blockOffset = 64;
        private bool disposed;
        private bool exhausted;

        /// <summary>
        /// Initializes a new instance of the <see cref="Salsa20StreamCipher" /> class.
        /// </summary>
        /// <param name="key">The 32-byte Salsa20 key.</param>
        /// <param name="nonce">The 8-byte nonce.</param>
        /// <param name="initialCounter">The initial 64-bit block counter.</param>
        public Salsa20StreamCipher(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ulong initialCounter = 0)
        {
            if (key.Length != 32 || nonce.Length != 8)
            {
                throw new ArgumentException("Salsa20 requires a 32-byte key and 8-byte nonce.");
            }

            this.Initialize(key, nonce, initialCounter);
        }

        /// <summary>
        /// Applies the Salsa20 keystream to <paramref name="data"/>.
        /// </summary>
        /// <param name="data">The data to transform in place.</param>
        /// <remarks>
        /// The keystream is consumed across calls, so two calls continue where the first
        /// stopped. Applying the keystream twice returns the original bytes, and the
        /// counter is exhausted after 2^64 blocks, at which point a further call throws
        /// rather than repeating the keystream.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        /// <exception cref="CryptographicException">
        /// The request would consume more bytes than the remaining 64-bit block counter
        /// can produce. The exception is thrown before <paramref name="data"/> is
        /// modified; satisfying the request would repeat a keystream under the same
        /// nonce.
        /// </exception>
        public void Transform(Span<byte> data)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            this.EnsureCapacity(data.Length);

            foreach (ref var value in data)
            {
                if (this.blockOffset == this.block.Length)
                {
                    if (this.exhausted)
                    {
                        throw new CryptographicException(
                            "Salsa20 cannot reuse a nonce after the block counter is exhausted.");
                    }

                    this.GenerateBlock();
                }

                value ^= this.block[this.blockOffset++];
            }
        }

        /// <summary>
        /// Zeroes the keystream block and the state, and marks the instance disposed.
        /// </summary>
        /// <remarks>
        /// The keystream and the counter state are the only secrets the instance holds,
        /// and both are cleared. Disposing twice is safe, and <see cref="Transform"/>
        /// throws afterwards.
        /// </remarks>
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(this.block);
            Array.Clear(this.state);
            this.disposed = true;
        }

        private void Initialize(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ulong initialCounter)
        {
            this.state[0] = 0x61707865;
            this.state[5] = 0x3320646E;
            this.state[10] = 0x79622D32;
            this.state[15] = 0x6B206574;
            for (var index = 0; index < 4; index++)
            {
                this.state[index + 1] = BinaryPrimitives.ReadUInt32LittleEndian(
                    key.Slice(index * 4, 4));
                this.state[index + 11] = BinaryPrimitives.ReadUInt32LittleEndian(
                    key.Slice((index + 4) * 4, 4));
            }

            this.state[6] = BinaryPrimitives.ReadUInt32LittleEndian(nonce);
            this.state[7] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[4..]);
            this.state[8] = (uint)initialCounter;
            this.state[9] = (uint)(initialCounter >> 32);
        }

        private void EnsureCapacity(int count)
        {
            if (count <= 0)
            {
                return;
            }

            UInt128 buffered = (UInt128)(uint)(this.block.Length - this.blockOffset);
            UInt128 blocks = this.exhausted ? UInt128.Zero : this.GetRemainingBlocks();
            UInt128 neededBlocks = (UInt128)(((long)count + 63) / 64);

            if (blocks >= neededBlocks)
            {
                return;
            }

            buffered += blocks * 64;
            if (buffered < (UInt128)(uint)count)
            {
                throw new CryptographicException(
                    "Salsa20 cannot reuse a nonce after the block counter is exhausted.");
            }
        }

        private UInt128 GetRemainingBlocks()
        {
            var counter = ((UInt128)this.state[9] << 32) | this.state[8];
            return ((UInt128)ulong.MaxValue - counter) + 1;
        }

        private void GenerateBlock()
        {
            Span<uint> working = stackalloc uint[16];
            Salsa20Core.Permute(20, this.state, working);

            for (var index = 0; index < 16; index++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(this.block.AsSpan(index * 4, 4), working[index] + this.state[index]);
            }

            this.exhausted = this.state[8] == uint.MaxValue && this.state[9] == uint.MaxValue;
            this.state[8]++;
            if (this.state[8] == 0)
                this.state[9]++;
            this.blockOffset = 0;
        }
    }
}
