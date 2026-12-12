using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides the shared FIPS 180-4 SHA-512 compression function for truncated variants.
    /// </summary>
    public abstract class Sha512Truncated : HashAlgorithm
    {
        private const int BlockSize = 128;

        private readonly byte[] buffer = new byte[BlockSize];
        private readonly ulong[] initialState;
        private readonly ulong[] state = new ulong[8];
        private readonly int digestSize;

        private int bufferLength;
        private ulong totalLengthHigh;
        private ulong totalLengthLow;

        /// <summary>
        /// Initializes a new instance of the <see cref="Sha512Truncated"/> class.
        ///
        /// Initializes a SHA-512 truncated variant.
        /// </summary>
        /// <param name="initialState">The algorithm-specific initial state.</param>
        /// <param name="digestSize">The output size in bytes.</param>
        protected Sha512Truncated(ReadOnlySpan<ulong> initialState, int digestSize)
        {
            if (initialState.Length != 8)
            {
                throw new ArgumentException("The SHA-512 state must contain eight words.", nameof(initialState));
            }

            this.initialState = initialState.ToArray();
            this.digestSize = digestSize;
            this.HashSizeValue = digestSize * 8;
            this.Initialize();
        }

        /// <inheritdoc />
        public override void Initialize()
        {
            this.initialState.CopyTo(this.state, 0);
            this.bufferLength = 0;
            this.totalLengthHigh = 0;
            this.totalLengthLow = 0;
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
        /// Finishes the hash and returns the truncated digest.
        /// </summary>
        /// <returns>
        /// The truncated digest, as many bytes as the truncation asks for.
        /// </returns>
        /// <remarks>
        /// The full SHA-512 digest is computed and then cut to the requested length,
        /// which is what makes the truncated form a prefix of the full one and therefore
        /// interchangeable with any other SHA-512 implementation truncated the same way.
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
            var bitLengthHigh = (this.totalLengthHigh << 3) | (this.totalLengthLow >> 61);
            var bitLengthLow = this.totalLengthLow << 3;

            this.buffer[this.bufferLength++] = 0x80;
            if (this.bufferLength > 112)
            {
                this.buffer.AsSpan(this.bufferLength).Clear();
                this.Transform(this.buffer);
                this.bufferLength = 0;
            }

            this.buffer.AsSpan(this.bufferLength, 112 - this.bufferLength).Clear();
            BinaryPrimitives.WriteUInt64BigEndian(this.buffer.AsSpan(112), bitLengthHigh);
            BinaryPrimitives.WriteUInt64BigEndian(this.buffer.AsSpan(120), bitLengthLow);
            this.Transform(this.buffer);

            var hash = new byte[this.digestSize];
            var fullWords = this.digestSize / sizeof(ulong);
            for (var index = 0; index < fullWords; index++)
            {
                BinaryPrimitives.WriteUInt64BigEndian(hash.AsSpan(index * sizeof(ulong)), this.state[index]);
            }

            var remainingBytes = this.digestSize % sizeof(ulong);
            if (remainingBytes > 0)
            {
                Span<byte> lastWord = stackalloc byte[sizeof(ulong)];
                BinaryPrimitives.WriteUInt64BigEndian(lastWord, this.state[fullWords]);
                lastWord[..remainingBytes].CopyTo(hash.AsSpan(fullWords * sizeof(ulong)));
                CryptographicOperations.ZeroMemory(lastWord);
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
                    System.Runtime.InteropServices.MemoryMarshal.AsBytes(this.initialState.AsSpan()));
                CryptographicOperations.ZeroMemory(
                    System.Runtime.InteropServices.MemoryMarshal.AsBytes(this.state.AsSpan()));
            }

            base.Dispose(disposing);
        }

        private void Append(ReadOnlySpan<byte> data)
        {
            var previousLength = this.totalLengthLow;
            this.totalLengthLow += (ulong)data.Length;
            if (this.totalLengthLow < previousLength)
            {
                this.totalLengthHigh++;
            }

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
            Span<ulong> words = stackalloc ulong[80];
            for (var index = 0; index < 16; index++)
            {
                words[index] = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(index * 8, 8));
            }

            for (var index = 16; index < words.Length; index++)
            {
                var first = BitOperations.RotateRight(words[index - 15], 1) ^
                    BitOperations.RotateRight(words[index - 15], 8) ^ (words[index - 15] >> 7);
                var second = BitOperations.RotateRight(words[index - 2], 19) ^
                    BitOperations.RotateRight(words[index - 2], 61) ^ (words[index - 2] >> 6);
                words[index] = words[index - 16] + first + words[index - 7] + second;
            }

            var a = this.state[0];
            var b = this.state[1];
            var c = this.state[2];
            var d = this.state[3];
            var e = this.state[4];
            var f = this.state[5];
            var g = this.state[6];
            var h = this.state[7];
            for (var index = 0; index < 80; index++)
            {
                var sigma1 = BitOperations.RotateRight(e, 14) ^ BitOperations.RotateRight(e, 18) ^
                    BitOperations.RotateRight(e, 41);
                var choose = (e & f) ^ (~e & g);
                var temporary1 = h + sigma1 + choose + Constants[index] + words[index];
                var sigma0 = BitOperations.RotateRight(a, 28) ^ BitOperations.RotateRight(a, 34) ^
                    BitOperations.RotateRight(a, 39);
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
            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(words));
        }

        private static ReadOnlySpan<ulong> Constants =>
        [
            0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
            0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
            0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
            0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
            0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
            0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
            0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
            0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
            0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
            0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
            0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
            0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
            0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
            0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
            0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
            0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
            0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
            0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
            0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
            0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
        ];
    }
}
