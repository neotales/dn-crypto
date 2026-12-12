using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Computes SHA3-224 as specified by FIPS 202.
    /// </summary>
    public sealed class Sha3_224 : HashAlgorithm
    {
        private const int RateInBytes = 144;

        private readonly byte[] buffer = new byte[RateInBytes];
        private readonly ulong[] state = new ulong[25];

        private int bufferLength;

        /// <summary>
        /// Initializes a new instance of the <see cref="Sha3_224"/> class.
        /// </summary>
        public Sha3_224()
        {
            this.HashSizeValue = 224;
            this.Initialize();
        }

        /// <summary>
        /// Computes a SHA3-224 digest for the supplied data.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <returns>The 28 byte digest, in a new array.</returns>
        public static byte[] HashData(ReadOnlySpan<byte> source)
        {
            using var hash = new Sha3_224();
            var output = new byte[28];
            hash.TryComputeHash(source, output, out _);
            return output;
        }

        /// <summary>
        /// Computes a SHA3-224 digest into a caller-provided buffer.
        /// </summary>
        /// <param name="source">The bytes to hash. They are not modified.</param>
        /// <param name="destination">A span of at least the digest length to write the digest into.</param>
        /// <param name="bytesWritten">Receives the number of bytes written.</param>
        /// <returns><see langword="true"/> when <paramref name="destination"/> was large enough; <see langword="false"/> otherwise.</returns>
        public static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
        {
            using var hash = new Sha3_224();
            return hash.TryComputeHash(source, destination, out bytesWritten);
        }

        /// <inheritdoc />
        public override void Initialize()
        {
            CryptographicOperations.ZeroMemory(this.buffer);
            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(this.state.AsSpan()));
            this.bufferLength = 0;
        }

        /// <summary>
        /// Absorbs a run of message bytes into the sponge state.
        /// </summary>
        /// <param name="data">The message bytes to absorb.</param>
        internal void AppendData(ReadOnlySpan<byte> data)
        {
            this.Append(data);
        }

        /// <summary>
        /// Pads, squeezes and returns the digest.
        /// </summary>
        /// <returns>The 28 byte SHA3-224 digest.</returns>
        /// <remarks>
        /// The domain separation byte and the rate are applied here, and the returned
        /// array is a fresh allocation. The state is squeezed and cannot be continued,
        /// so a second call starts a new message.
        /// </remarks>
        internal byte[] FinalizeData()
        {
            return this.HashFinal();
        }

        /// <inheritdoc />
        protected override void HashCore(byte[] array, int ibStart, int cbSize)
        {
            this.Append(array.AsSpan(ibStart, cbSize));
        }

        /// <inheritdoc />
        protected override void HashCore(ReadOnlySpan<byte> source)
        {
            this.Append(source);
        }

        /// <inheritdoc />
        protected override byte[] HashFinal()
        {
            this.buffer[this.bufferLength] = 0x06;
            this.buffer[^1] |= 0x80;
            this.Absorb(this.buffer);

            var hash = new byte[28];
            for (var index = 0; index < 3; index++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(hash.AsSpan(index * sizeof(ulong)), this.state[index]);
            }

            Span<byte> finalLane = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64LittleEndian(finalLane, this.state[3]);
            finalLane[..4].CopyTo(hash.AsSpan(24));
            CryptographicOperations.ZeroMemory(finalLane);
            return hash;
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                CryptographicOperations.ZeroMemory(this.buffer);
                CryptographicOperations.ZeroMemory(
                    System.Runtime.InteropServices.MemoryMarshal.AsBytes(this.state.AsSpan()));
            }

            base.Dispose(disposing);
        }

        private static void Permute(Span<ulong> state)
        {
            Span<ulong> column = stackalloc ulong[5];
            Span<ulong> delta = stackalloc ulong[5];
            Span<ulong> temporary = stackalloc ulong[25];

            for (var round = 0; round < RoundConstants.Length; round++)
            {
                for (var x = 0; x < 5; x++)
                {
                    column[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^
                        state[x + 20];
                }

                for (var x = 0; x < 5; x++)
                {
                    delta[x] = column[(x + 4) % 5] ^
                        BitOperations.RotateLeft(column[(x + 1) % 5], 1);
                }

                for (var x = 0; x < 5; x++)
                {
                    for (var y = 0; y < 5; y++)
                    {
                        state[x + (5 * y)] ^= delta[x];
                    }
                }

                for (var x = 0; x < 5; x++)
                {
                    for (var y = 0; y < 5; y++)
                    {
                        var targetX = y;
                        var targetY = ((2 * x) + (3 * y)) % 5;
                        temporary[targetX + (5 * targetY)] = BitOperations.RotateLeft(
                            state[x + (5 * y)],
                            RotationOffsets[x + (5 * y)]);
                    }
                }

                for (var x = 0; x < 5; x++)
                {
                    for (var y = 0; y < 5; y++)
                    {
                        state[x + (5 * y)] = temporary[x + (5 * y)] ^
                            ((~temporary[((x + 1) % 5) + (5 * y)]) &
                            temporary[((x + 2) % 5) + (5 * y)]);
                    }
                }

                state[0] ^= RoundConstants[round];
            }

            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(column));
            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(delta));
            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(temporary));
        }

        private void Append(ReadOnlySpan<byte> data)
        {
            if (this.bufferLength > 0)
            {
                var copied = Math.Min(RateInBytes - this.bufferLength, data.Length);
                data[..copied].CopyTo(this.buffer.AsSpan(this.bufferLength));
                this.bufferLength += copied;
                data = data[copied..];
                if (this.bufferLength == RateInBytes)
                {
                    this.Absorb(this.buffer);
                    this.buffer.AsSpan().Clear();
                    this.bufferLength = 0;
                }

                if (data.IsEmpty)
                {
                    return;
                }
            }

            while (data.Length >= RateInBytes)
            {
                this.Absorb(data[..RateInBytes]);
                data = data[RateInBytes..];
            }

            data.CopyTo(this.buffer);
            this.bufferLength = data.Length;
        }

        private void Absorb(ReadOnlySpan<byte> block)
        {
            for (var index = 0; index < RateInBytes / sizeof(ulong); index++)
            {
                this.state[index] ^= BinaryPrimitives.ReadUInt64LittleEndian(
                    block.Slice(index * sizeof(ulong), sizeof(ulong)));
            }

            Permute(this.state);
        }

        private static ReadOnlySpan<int> RotationOffsets =>
        [
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14,
        ];

        private static ReadOnlySpan<ulong> RoundConstants =>
        [
            0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
            0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
            0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
        ];
    }
}
