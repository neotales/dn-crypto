using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides a stateful RFC 8439 ChaCha20 stream transform.
    /// </summary>
    public sealed class ChaCha20StreamCipher : IDisposable
    {
        private static readonly Vector128<byte> laneRotate1 =
            Vector128.Create((byte)4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3);

        private static readonly Vector128<byte> laneRotate2 =
            Vector128.Create((byte)8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);

        private static readonly Vector128<byte> laneRotate3 =
            Vector128.Create((byte)12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);

        private readonly uint[] state = new uint[16];
        private readonly byte[] block = new byte[64];
        private int blockOffset = 64;
        private bool disposed;
        private bool exhausted;

        /// <summary>
        /// Initializes a new instance of the <see cref="ChaCha20StreamCipher"/> class.
        /// </summary>
        /// <param name="key">The 32-byte ChaCha20 key.</param>
        /// <param name="nonce">The 12-byte nonce.</param>
        /// <param name="initialCounter">The initial block counter.</param>
        public ChaCha20StreamCipher(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint initialCounter = 0)
        {
            if (key.Length != 32 || nonce.Length != 12)
            {
                throw new ArgumentException("ChaCha20 requires a 32-byte key and 12-byte nonce.");
            }

            this.Initialize(key, nonce, initialCounter);
        }

        /// <summary>
        /// Applies the ChaCha20 keystream to <paramref name="data"/>.
        /// </summary>
        /// <param name="data">The data to transform in place.</param>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        /// <exception cref="CryptographicException">
        /// The request would consume more bytes than the remaining block counter can
        /// produce. The exception is thrown before <paramref name="data"/> is modified.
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
                            "ChaCha20 cannot reuse a nonce after the block counter is exhausted.");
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
        /// and both are cleared. Disposing twice is safe, and
        /// <see cref="Transform"/> throws afterwards.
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

        private static void QuarterRound(
            ref Vector128<uint> a,
            ref Vector128<uint> b,
            ref Vector128<uint> c,
            ref Vector128<uint> d)
        {
            a = Vector128.Add(a, b);
            d = RotateLeft(Vector128.Xor(d, a), 16);
            c = Vector128.Add(c, d);
            b = RotateLeft(Vector128.Xor(b, c), 12);
            a = Vector128.Add(a, b);
            d = RotateLeft(Vector128.Xor(d, a), 8);
            c = Vector128.Add(c, d);
            b = RotateLeft(Vector128.Xor(b, c), 7);
        }

        private static Vector128<uint> RotateLeft(Vector128<uint> value, int bits)
            => Vector128.BitwiseOr(
                Vector128.ShiftLeft(value, bits),
                Vector128.ShiftRightLogical(value, 32 - bits));

        private static Vector128<uint> RotateLanes(Vector128<uint> value, int lanes)
        {
            var indices = lanes switch
            {
                1 => laneRotate1,
                2 => laneRotate2,
                3 => laneRotate3,
                _ => throw new ArgumentOutOfRangeException(nameof(lanes)),
            };

            return Vector128.Shuffle(value.AsByte(), indices).AsUInt32();
        }

        private void Initialize(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint initialCounter)
        {
            this.state[0] = 0x61707865;
            this.state[1] = 0x3320646E;
            this.state[2] = 0x79622D32;
            this.state[3] = 0x6B206574;
            for (var index = 0; index < 8; index++)
            {
                this.state[index + 4] = BinaryPrimitives.ReadUInt32LittleEndian(
                    key.Slice(index * 4, 4));
            }

            this.state[12] = initialCounter;
            for (var index = 0; index < 3; index++)
            {
                this.state[index + 13] = BinaryPrimitives.ReadUInt32LittleEndian(
                    nonce.Slice(index * 4, 4));
            }
        }

        private void EnsureCapacity(int count)
        {
            if (count <= 0)
            {
                return;
            }

            UInt128 buffered = (UInt128)(uint)(this.block.Length - this.blockOffset);
            UInt128 blocks = this.exhausted
                ? UInt128.Zero
                : ((UInt128)uint.MaxValue - this.state[12]) + 1;
            UInt128 neededBlocks = (UInt128)(((long)count + 63) / 64);

            if (blocks >= neededBlocks)
            {
                return;
            }

            buffered += blocks * 64;
            if (buffered < (UInt128)(uint)count)
            {
                throw new CryptographicException(
                    "ChaCha20 cannot reuse a nonce after the block counter is exhausted.");
            }
        }

        private void GenerateBlock()
        {
            Vector128<uint> x0 = Vector128.Create(this.state[0], this.state[1], this.state[2], this.state[3]);
            Vector128<uint> x1 = Vector128.Create(this.state[4], this.state[5], this.state[6], this.state[7]);
            Vector128<uint> x2 = Vector128.Create(this.state[8], this.state[9], this.state[10], this.state[11]);
            Vector128<uint> x3 = Vector128.Create(this.state[12], this.state[13], this.state[14], this.state[15]);
            Vector128<uint> start0 = x0;
            Vector128<uint> start1 = x1;
            Vector128<uint> start2 = x2;
            Vector128<uint> start3 = x3;

            for (var round = 0; round < 10; round++)
            {
                QuarterRound(ref x0, ref x1, ref x2, ref x3);
                x1 = RotateLanes(x1, 1);
                x2 = RotateLanes(x2, 2);
                x3 = RotateLanes(x3, 3);

                QuarterRound(ref x0, ref x1, ref x2, ref x3);
                x1 = RotateLanes(x1, 3);
                x2 = RotateLanes(x2, 2);
                x3 = RotateLanes(x3, 1);
            }

            x0 = Vector128.Add(x0, start0);
            x1 = Vector128.Add(x1, start1);
            x2 = Vector128.Add(x2, start2);
            x3 = Vector128.Add(x3, start3);

            Span<uint> working = stackalloc uint[16];
            x0.CopyTo(working.Slice(0, 4));
            x1.CopyTo(working.Slice(4, 4));
            x2.CopyTo(working.Slice(8, 4));
            x3.CopyTo(working.Slice(12, 4));

            for (var index = 0; index < 16; index++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(this.block.AsSpan(index * 4, 4), working[index]);
            }

            this.exhausted = this.state[12] == uint.MaxValue;
            this.state[12]++;
            this.blockOffset = 0;
        }
    }
}
