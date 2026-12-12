using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// The ChaCha20 implementation.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var key = new byte[32];
    /// var iv = new byte[12];
    /// var transform = new ChaCha20Transform(key, iv, ChaChaRound.Twenty);
    /// </code>
    /// </example>
    /// <para>See https://cr.yp.to/chacha/chacha-20080128.pdf for the specification.</para>
    /// </remarks>
    internal class ChaCha20Transform : ICryptoTransform
    {
        // https://dotnetfiddle.net/Bh4ijW
        private static readonly uint[] sigma = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574];

        private static readonly uint[] tau = [0x61707865, 0x3120646E, 0x79622D36, 0x6B206574];

        private static readonly Vector128<byte> laneRotate1 =
            Vector128.Create((byte)4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3);

        private static readonly Vector128<byte> laneRotate2 =
            Vector128.Create((byte)8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);

        private static readonly Vector128<byte> laneRotate3 =
            Vector128.Create((byte)12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);

        private readonly int rounds;

        private readonly bool skipXor;

        private readonly uint[] state;

        private readonly uint[] stateBuffer = new uint[16];

        private readonly byte[] bitSet = new byte[64];

        private readonly int counterWords;

        private bool isDisposed;

        private bool counterExhausted;

        private int bytesRemaining;

        /// <summary>
        /// Initializes a new instance of the <see cref="ChaCha20Transform"/> class.
        /// </summary>
        /// <param name="key">
        /// The 16 or 32 byte ChaCha20 key. A 16 byte key selects the original
        /// sigma variant.
        /// </param>
        /// <param name="iv">
        /// The nonce. 8 bytes is the original 64-bit nonce, 12 bytes is the RFC 8439
        /// nonce, and 16 bytes is the original 128-bit nonce, which replaces the block
        /// counter with its own first word.
        /// </param>
        /// <param name="rounds">The number of rounds the permutation runs.</param>
        /// <param name="skipXor">
        /// <see langword="true"/> to emit the raw keystream instead of XORing it with
        /// the input.
        /// </param>
        /// <param name="counter">The first block counter, for the 8 and 12 byte nonce forms.</param>
        public ChaCha20Transform(byte[] key, byte[] iv, ChaChaRound rounds, bool skipXor = false, int counter = 0)
        {
            this.skipXor = skipXor;
            this.rounds = (int)rounds;
            ValidateRounds(this.rounds);
            this.state = CreateState(key, iv, counter);
            this.counterWords = iv.Length switch
            {
                8 => 2,
                12 => 1,
                16 => 4,
                _ => throw new ArgumentException(
                    "ChaCha20 requires an 8, 12 or 16 byte nonce.",
                    nameof(iv)),
            };
        }

        /// <summary>Finalizes an instance of the <see cref="ChaCha20Transform"/> class.</summary>
        /// <remarks>
        /// The transform holds the key in its state and the keystream in its buffer, so
        /// an instance the caller forgot to dispose would leave both in a heap that a
        /// dump could read. The finalizer is a last resort and not a substitute for
        /// <see cref="Dispose()"/>.
        /// </remarks>
        ~ChaCha20Transform()
        {
            this.Dispose(false);
        }

        /// <summary>
        /// Gets a value indicating whether the transform can be applied to a second
        /// message.
        /// </summary>
        /// <remarks>
        /// Always <see langword="false"/>. A ChaCha20 transform carries a block counter
        /// that advances as it runs, so a second message would be encrypted under a
        /// different part of the keystream and would not decrypt. Create a new transform
        /// for every message.
        /// </remarks>
        public bool CanReuseTransform => false;

        /// <summary>
        /// Gets a value indicating whether the transform accepts more than one block at
        /// a time.
        /// </summary>
        /// <remarks>
        /// Always <see langword="true"/>. The keystream is a byte stream, so a partial
        /// block left over from one call is continued by the next.
        /// </remarks>
        public bool CanTransformMultipleBlocks => true;

        /// <summary>
        /// Gets the block size in bytes: always 64.
        /// </summary>
        /// <remarks>
        /// The value is what the ChaCha20 specification calls the block size. A caller
        /// should not use it to size a buffer: the transform accepts and produces any
        /// number of bytes and keeps the remainder itself.
        /// </remarks>
        public int InputBlockSize => 64;

        /// <summary>
        /// Gets the output block size in bytes: always 64.
        /// </summary>
        /// <remarks>
        /// Equal to <see cref="InputBlockSize"/>, because the transform neither pads nor
        /// consumes.
        /// </remarks>
        public int OutputBlockSize => 64;

        /// <summary>
        /// Transforms a run of bytes, continuing from wherever the last call stopped.
        /// </summary>
        /// <param name="inputBuffer">The buffer to read from.</param>
        /// <param name="inputOffset">The offset of the first byte to read.</param>
        /// <param name="inputCount">The number of bytes to transform.</param>
        /// <param name="outputBuffer">The buffer to write to.</param>
        /// <param name="outputOffset">The offset of the first byte to write.</param>
        /// <returns>The number of bytes written to <paramref name="outputBuffer"/>.</returns>
        /// <remarks>
        /// <paramref name="inputBuffer"/> and <paramref name="outputBuffer"/> may be the
        /// same array. The keystream is consumed across calls, so the second call
        /// continues where the first stopped, and a call of zero bytes is harmless.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The transform is disposed.</exception>
        /// <exception cref="CryptographicException">
        /// The request would consume more bytes than the remaining block counter can
        /// produce. The exception is thrown before <paramref name="outputBuffer"/> is
        /// modified.
        /// </exception>
        public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
        {
            this.CheckDisposed();
            this.EnsureCapacity(inputCount);

            int bytesTransformed = 0;

            while (inputCount > 0)
            {
                if (this.bytesRemaining == 0)
                {
                    if (this.counterExhausted)
                    {
                        throw new CryptographicException(
                            "ChaCha20 cannot reuse a nonce after the block counter is exhausted.");
                    }

                    this.counterExhausted = AddXorRotate(
                        this.rounds,
                        this.state,
                        this.stateBuffer,
                        this.bitSet,
                        this.counterWords);
                    this.bytesRemaining = 64;
                }

                var length = Math.Min(this.bytesRemaining, inputCount);
                var keystreamOffset = this.bitSet.Length - this.bytesRemaining;

                if (this.skipXor)
                {
                    Array.Copy(this.bitSet, keystreamOffset, outputBuffer, outputOffset, length);
                }
                else
                {
                    for (int i = 0; i < length; i++)
                        outputBuffer[outputOffset + i] = (byte)(inputBuffer[inputOffset + i] ^ this.bitSet[keystreamOffset + i]);
                }

                this.bytesRemaining -= length;
                bytesTransformed += length;
                inputCount -= length;
                outputOffset += length;
                inputOffset += length;
            }

            return bytesTransformed;
        }

        /// <summary>
        /// Transforms the last run of bytes and returns it.
        /// </summary>
        /// <param name="inputBuffer">The buffer to read from.</param>
        /// <param name="inputOffset">The offset of the first byte to read.</param>
        /// <param name="inputCount">The number of bytes to transform.</param>
        /// <returns>A new array holding the transformed bytes.</returns>
        /// <remarks>
        /// The name is what <see cref="ICryptoTransform"/> requires. Nothing is padded
        /// or flushed, so the result is exactly <paramref name="inputCount"/> bytes and
        /// a further call would be legal; the only difference from
        /// <see cref="TransformBlock"/> is that this one allocates the output.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The transform is disposed.</exception>
        public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
        {
            this.CheckDisposed();

            byte[] output = new byte[inputCount];
            this.TransformBlock(inputBuffer, inputOffset, inputCount, output, 0);
            return output;
        }

        /// <summary>
        /// Clears the keystream and the state, and marks the transform disposed.
        /// </summary>
        /// <remarks>
        /// The key lives in the state, so clearing it is the point of disposing. Every
        /// transform member throws <see cref="ObjectDisposedException"/> afterwards, and
        /// disposing twice is safe.
        /// </remarks>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Builds the 16 word ChaCha20 state from a key, a nonce and a block counter.
        /// </summary>
        /// <param name="key">The 16 or 32 byte key.</param>
        /// <param name="iv">The 8, 12 or 16 byte nonce.</param>
        /// <param name="counter">The first block counter, for the 8 and 12 byte nonce forms.</param>
        /// <returns>A new 16 element state array.</returns>
        /// <remarks>
        /// <para>
        /// The constants are sigma for a 32 byte key and tau for a 16 byte key, which is
        /// what separates the original ChaCha20 from the reduced key variant. A 16 byte
        /// nonce is laid out with the counter in the first word, so the
        /// <paramref name="counter"/> argument is ignored for that form.
        /// </para>
        /// <para>
        /// A nonce of any other length and a key of any other length are rejected
        /// rather than leaving state words at zero.
        /// </para>
        /// </remarks>
        internal static uint[] CreateState(byte[] key, byte[] iv, int counter)
        {
            ValidateKey(key);
            ValidateIv(iv);

            var state = new uint[16];
            var constants = key.Length == 32 ? sigma : tau;
            var offset = key.Length - 16;

            state[0] = constants[0];
            state[1] = constants[1];
            state[2] = constants[2];
            state[3] = constants[3];

            var keySpan = key.AsSpan();
            var ivSpan = iv.AsSpan();

            state[4] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(0, 4));
            state[5] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(4, 4));
            state[6] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(8, 4));
            state[7] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(12, 4));

            state[8] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset, 4));
            state[9] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 4, 4));
            state[10] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 8, 4));
            state[11] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 12, 4));

            state[12] = (uint)counter;
            switch (iv.Length)
            {
                // the test cases only uses 8
                // https://github.com/secworks/chacha_testvectors/blob/master/src/gen_chacha_testvectors.c
                case 8:
                    state[13] = 0;
                    state[14] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(0, 4));
                    state[15] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(4, 4));
                    break;
                case 12:
                    state[13] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(0, 4));
                    state[14] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(4, 4));
                    state[15] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(8, 4));
                    break;
                case 16:
                    // overwrites the counter
                    state[12] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(0, 4));
                    state[13] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(4, 4));
                    state[14] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(8, 4));
                    state[15] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(12, 4));
                    break;
            }

            return state;
        }

        /// <summary>
        /// Runs the permutation once, adds the state back, and writes the 64 byte block.
        /// </summary>
        /// <param name="rounds">The number of rounds the permutation runs.</param>
        /// <param name="state">The state, whose counter word is advanced by one.</param>
        /// <param name="buffer">A 16 element working array the caller supplies.</param>
        /// <param name="output">A 64 byte array that receives the block.</param>
        /// <remarks>
        /// The state is advanced here rather than by the caller, so a transform that
        /// keeps two blocks in hand still advances exactly once per generated block. This
        /// overload is for the 12 byte nonce: its counter is the single word at
        /// <c>state[12]</c>, and wrapping it does not carry into a nonce word.
        /// </remarks>
        internal static void AddXorRotate(int rounds, uint[] state, uint[] buffer, byte[] output)
            => AddXorRotate(rounds, state, buffer, output, 1);

        /// <summary>
        /// Runs the permutation once, adds the state back, writes the 64 byte block, and
        /// advances the block counter.
        /// </summary>
        /// <param name="rounds">The number of rounds the permutation runs.</param>
        /// <param name="state">The state, whose counter words are advanced.</param>
        /// <param name="buffer">A 16 element working array the caller supplies.</param>
        /// <param name="output">A 64 byte array that receives the block.</param>
        /// <param name="counterWords">
        /// How many words starting at <c>state[12]</c> hold the block counter: 2 for the
        /// 64-bit counter of the 8 byte nonce, 1 for the 32-bit counter of the 12 byte
        /// nonce, and 4 for the 128-bit counter of the 16 byte nonce.
        /// </param>
        /// <returns>
        /// <see langword="true"/> when the counter wrapped and another block would reuse
        /// the keystream.
        /// </returns>
        internal static bool AddXorRotate(
            int rounds,
            uint[] state,
            uint[] buffer,
            byte[] output,
            int counterWords)
        {
            ValidateRounds(rounds);
            if (counterWords is < 1 or > 4)
            {
                throw new ArgumentOutOfRangeException(nameof(counterWords));
            }

            Vector128<uint> x0 = Vector128.Create(state[0], state[1], state[2], state[3]);
            Vector128<uint> x1 = Vector128.Create(state[4], state[5], state[6], state[7]);
            Vector128<uint> x2 = Vector128.Create(state[8], state[9], state[10], state[11]);
            Vector128<uint> x3 = Vector128.Create(state[12], state[13], state[14], state[15]);
            Vector128<uint> start0 = x0;
            Vector128<uint> start1 = x1;
            Vector128<uint> start2 = x2;
            Vector128<uint> start3 = x3;

            for (int i = rounds; i > 0; i -= 2)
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

            x0.CopyTo(buffer.AsSpan(0, 4));
            x1.CopyTo(buffer.AsSpan(4, 4));
            x2.CopyTo(buffer.AsSpan(8, 4));
            x3.CopyTo(buffer.AsSpan(12, 4));

            for (int i = 16; i-- > 0;)
            {
                // converts unit to little endian using an offset.
                output[i << 2] = (byte)buffer[i];
                output[(i << 2) + 1] = (byte)(buffer[i] >> 8);
                output[(i << 2) + 2] = (byte)(buffer[i] >> 16);
                output[(i << 2) + 3] = (byte)(buffer[i] >> 24);
            }

            return AdvanceCounter(state, counterWords);
        }

        /// <summary>
        /// Rejects a round count that the <see cref="ChaChaRound"/> enum does not define.
        /// </summary>
        /// <param name="rounds">The number of rounds the permutation is asked to run.</param>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="rounds"/> is not 8, 12 or 20.
        /// </exception>
        internal static void ValidateRounds(int rounds)
        {
            if (rounds is not (8 or 12 or 20))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(rounds),
                    rounds,
                    "ChaCha20 rounds must be 8, 12 or 20.");
            }
        }

        /// <summary>
        /// Clears the keystream and the state.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="Dispose()"/> rather than
        /// from a finalizer.
        /// </param>
        /// <remarks>
        /// Both paths clear. The finalizer calls this method with
        /// <see langword="false"/>, and the arrays are ordinary managed arrays, so
        /// clearing them there is safe and is the last chance to remove the key and
        /// keystream from the heap.
        /// </remarks>
        protected virtual void Dispose(bool disposing)
        {
            if (this.isDisposed)
                return;

            this.isDisposed = true;
            Array.Clear(this.bitSet, 0, this.bitSet.Length);
            Array.Clear(this.stateBuffer, 0, this.stateBuffer.Length);
            if (this.state is not null)
            {
                Array.Clear(this.state, 0, this.state.Length);
            }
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

        private static bool AdvanceCounter(uint[] state, int counterWords)
        {
            for (int i = 0; i < counterWords; i++)
            {
                state[12 + i] = unchecked(state[12 + i] + 1);
                if (state[12 + i] != 0)
                    return false;
            }

            return true;
        }

        private static void ValidateKey(byte[] key)
        {
            ArgumentNullException.ThrowIfNull(key);

            if (key.Length is not (16 or 32))
            {
                throw new CryptographicException("ChaCha20 requires a 16 or 32 byte key.");
            }
        }

        private static void ValidateIv(byte[] iv)
        {
            ArgumentNullException.ThrowIfNull(iv);

            if (iv.Length is not (8 or 12 or 16))
            {
                throw new ArgumentException(
                    "ChaCha20 requires an 8, 12 or 16 byte nonce.",
                    nameof(iv));
            }
        }

        private void EnsureCapacity(int count)
        {
            if (count <= 0)
            {
                return;
            }

            UInt128 buffered = (UInt128)(uint)this.bytesRemaining;
            UInt128 blocks = this.counterExhausted ? UInt128.Zero : this.GetRemainingBlocks();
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

        private UInt128 GetRemainingBlocks()
        {
            switch (this.counterWords)
            {
                case 1:
                    return ((UInt128)uint.MaxValue - this.state[12]) + 1;
                case 2:
                    var counter64 = ((UInt128)this.state[13] << 32) | this.state[12];
                    return ((UInt128)ulong.MaxValue - counter64) + 1;
                case 4:
                    var counter128 = ((UInt128)this.state[15] << 96)
                        | ((UInt128)this.state[14] << 64)
                        | ((UInt128)this.state[13] << 32)
                        | this.state[12];
                    return counter128 == 0
                        ? UInt128.MaxValue
                        : (UInt128.MaxValue - counter128) + 1;
                default:
                    return UInt128.Zero;
            }
        }

        private void CheckDisposed()
        {
            ObjectDisposedException.ThrowIf(this.isDisposed, this);
        }
    }
}
