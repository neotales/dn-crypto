using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Computes SHA-224 as specified by FIPS 180-4.
    /// </summary>
    public sealed class Sha224 : HashAlgorithm
    {
        private const int BlockSize = 64;

        private readonly byte[] buffer = new byte[BlockSize];
        private readonly uint[] state = new uint[8];

        private int bufferLength;
        private ulong totalLength;

        /// <summary>
        /// Initializes a new instance of the <see cref="Sha224"/> class.
        /// </summary>
        public Sha224()
        {
            this.HashSizeValue = 224;
            this.Initialize();
        }

        /// <summary>
        /// Computes a SHA-224 digest for the supplied data.
        /// </summary>
        /// <param name="source">The data to hash.</param>
        /// <returns>The 28-byte digest.</returns>
        public static byte[] HashData(ReadOnlySpan<byte> source)
        {
            using var hash = new Sha224();
            var output = new byte[28];
            hash.TryComputeHash(source, output, out _);
            return output;
        }

        /// <summary>
        /// Computes a SHA-224 digest into a caller-provided buffer.
        /// </summary>
        /// <param name="source">The data to hash.</param>
        /// <param name="destination">The destination buffer.</param>
        /// <param name="bytesWritten">The number of digest bytes written.</param>
        /// <returns><c>true</c> when <paramref name="destination"/> is large enough.</returns>
        public static bool TryHashData(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
        {
            using var hash = new Sha224();
            return hash.TryComputeHash(source, destination, out bytesWritten);
        }

        /// <inheritdoc />
        public override void Initialize()
        {
            this.state[0] = 0xc1059ed8;
            this.state[1] = 0x367cd507;
            this.state[2] = 0x3070dd17;
            this.state[3] = 0xf70e5939;
            this.state[4] = 0xffc00b31;
            this.state[5] = 0x68581511;
            this.state[6] = 0x64f98fa7;
            this.state[7] = 0xbefa4fa4;
            this.bufferLength = 0;
            this.totalLength = 0;
            CryptographicOperations.ZeroMemory(this.buffer);
        }

        /// <summary>
        /// Absorbs a run of message bytes into the hash state.
        /// </summary>
        /// <param name="data">The message bytes to absorb.</param>
        internal void AppendData(ReadOnlySpan<byte> data)
        {
            this.Append(data);
        }

        /// <summary>
        /// Finishes the hash and returns the digest.
        /// </summary>
        /// <returns>The 28 byte SHA-224 digest.</returns>
        /// <remarks>
        /// The length padding and the final length block are applied here, and the
        /// returned array is a fresh allocation. A further call starts a new message
        /// rather than extending the old one.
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
            var bitLength = this.totalLength << 3;
            this.buffer[this.bufferLength++] = 0x80;
            if (this.bufferLength > 56)
            {
                this.buffer.AsSpan(this.bufferLength).Clear();
                this.Transform(this.buffer);
                this.bufferLength = 0;
            }

            this.buffer.AsSpan(this.bufferLength, 56 - this.bufferLength).Clear();
            BinaryPrimitives.WriteUInt64BigEndian(this.buffer.AsSpan(56), bitLength);
            this.Transform(this.buffer);

            var hash = new byte[28];
            for (var index = 0; index < 7; index++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(hash.AsSpan(index * 4), this.state[index]);
            }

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

        private void Append(ReadOnlySpan<byte> data)
        {
            this.totalLength += (ulong)data.Length;
            if (this.bufferLength > 0)
            {
                var copied = Math.Min(BlockSize - this.bufferLength, data.Length);
                data[..copied].CopyTo(this.buffer.AsSpan(this.bufferLength));
                this.bufferLength += copied;
                data = data[copied..];
                if (this.bufferLength == BlockSize)
                {
                    this.Transform(this.buffer);
                    this.bufferLength = 0;
                }

                if (data.IsEmpty)
                {
                    return;
                }
            }

            while (data.Length >= BlockSize)
            {
                this.Transform(data[..BlockSize]);
                data = data[BlockSize..];
            }

            data.CopyTo(this.buffer);
            this.bufferLength = data.Length;
        }

        private void Transform(ReadOnlySpan<byte> block)
        {
            Span<uint> words = stackalloc uint[64];
            for (var index = 0; index < 16; index++)
            {
                words[index] = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(index * 4, 4));
            }

            for (var index = 16; index < words.Length; index++)
            {
                var first = BitOperations.RotateRight(words[index - 15], 7) ^
                    BitOperations.RotateRight(words[index - 15], 18) ^ (words[index - 15] >> 3);
                var second = BitOperations.RotateRight(words[index - 2], 17) ^
                    BitOperations.RotateRight(words[index - 2], 19) ^ (words[index - 2] >> 10);
                words[index] = words[index - 16] + first + words[index - 7] + second;
            }

            uint a = this.state[0];
            uint b = this.state[1];
            uint c = this.state[2];
            uint d = this.state[3];
            uint e = this.state[4];
            uint f = this.state[5];
            uint g = this.state[6];
            uint h = this.state[7];
            for (var index = 0; index < 64; index++)
            {
                var sigma1 = BitOperations.RotateRight(e, 6) ^ BitOperations.RotateRight(e, 11) ^
                    BitOperations.RotateRight(e, 25);
                var choose = (e & f) ^ (~e & g);
                var temporary1 = h + sigma1 + choose + Constants[index] + words[index];
                var sigma0 = BitOperations.RotateRight(a, 2) ^ BitOperations.RotateRight(a, 13) ^
                    BitOperations.RotateRight(a, 22);
                var majority = (a & b) ^ (a & c) ^ (b & c);
                var temporary2 = sigma0 + majority;
                h = g;
                g = f;
                f = e;
                e = d + temporary1;
                d = c;
                c = b;
                b = a;
                a = temporary1 + temporary2;
            }

            this.state[0] += a;
            this.state[1] += b;
            this.state[2] += c;
            this.state[3] += d;
            this.state[4] += e;
            this.state[5] += f;
            this.state[6] += g;
            this.state[7] += h;
        }

        private static ReadOnlySpan<uint> Constants =>
        [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
            0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
            0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
            0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
            0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
    }
}
