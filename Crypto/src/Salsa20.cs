using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// An implementation of Salsa20, a stream cipher proposed by Daniel J. Bernstein available for
    /// use in the public domain.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Compatibility:</b> releases before the keystream-index fix restarted the
    /// keystream at the start of the current 64 byte block on every
    /// <c>TransformBlock</c> call. A message transformed in more than one call where
    /// any call ended mid-block therefore used repeated keystream and produced
    /// different output from this release. A single call for the whole message, or a
    /// call sequence whose lengths keep the stream on a 64 byte boundary, is
    /// unchanged. To read existing ciphertext, reproduce the original call boundaries
    /// and apply the old per-call reset; the boundaries are required because the old
    /// output cannot be recovered from the ciphertext alone. This type does not
    /// restore the unsafe reuse for new encryption. Re-encrypt new data with a fresh
    /// nonce.
    /// </para>
    /// <para>
    /// A transform whose block counter cannot satisfy a request throws
    /// <see cref="CryptographicException"/> before it writes to the destination.
    /// </para>
    /// </remarks>
    public sealed class Salsa20 : SymmetricAlgorithm
    {
        private KeySizes[]? legalBlockSizes;

        private KeySizes[]? legalKeySizes;

        private Csrng? rng;

        private SalsaRounds rounds = SalsaRounds.Twenty;

        /// <summary>
        /// Initializes a new instance of the <see cref="Salsa20"/> class.
        /// </summary>
        private Salsa20()
        {
#if NETSTANDARD2_0 || NETFRAMEWORK
            this.LegalBlockSizesValue = [new KeySizes(64, 64, 0)];
            this.LegalKeySizesValue = [new KeySizes(128, 256, 128)];
#endif
            this.BlockSize = 64;
            this.KeySize = 256;
            this.Rounds = SalsaRounds.Twenty;
        }

        /// <summary>
        /// Gets or sets the number of rounds that should be used.
        /// </summary>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var salsa = Salsa20.Create();
        /// salsa.Rounds = SalsaRounds.Twelve;
        /// Assert.Equal(SalsaRounds.Twelve, salsa.Rounds);
        /// </code>
        /// </example>
        /// <para>
        /// A value outside the <see cref="SalsaRounds"/> members is rejected rather than
        /// running a permutation with an undefined round count.
        /// </para>
        /// </remarks>
        public SalsaRounds Rounds
        {
            get
            {
                return this.rounds;
            }

            set
            {
                Salsa20Core.ValidateRounds((int)value);
                this.rounds = value;
            }
        }

        /// <summary>
        /// Gets or sets a value indicating whether gets or sets whether or skip a XOR operation during the transform block.
        /// </summary>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var salsa = Salsa20.Create();
        /// salsa.SkipXor = true;
        /// Assert.True(salsa.SkipXor);
        /// </code>
        /// </example>
        /// </remarks>
        public bool SkipXor
        {
            get; set;
        }

        /// <summary>
        /// Gets the block sizes, in bits, that are supported by the symmetric algorithm.
        /// </summary>
        public override KeySizes[] LegalBlockSizes
        {
            get
            {
                this.legalBlockSizes ??= [new KeySizes(64, 64, 0)];

                return this.legalBlockSizes;
            }
        }

        /// <summary>
        /// Gets the key sizes, in bits, that are supported by the symmetric algorithm.
        /// </summary>
        public override KeySizes[] LegalKeySizes
        {
            get
            {
                this.legalKeySizes ??= [new KeySizes(128, 256, 128)];
                return this.legalKeySizes;
            }
        }

        /// <summary>
        /// Creates a new instance of <see cref="Salsa20" />.
        /// </summary>
        /// <returns>A new instance of <see cref="Salsa20"/>.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var salsa = Salsa20.Create();
        /// salsa.Key = new byte[32];
        /// salsa.GenerateIV();
        /// </code>
        /// </example>
        /// </remarks>
        public static new Salsa20 Create()
        {
            return new Salsa20();
        }

        /// <summary>
        /// Creates a transform that decrypts with the given key and IV.
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">
        /// The initialization vector to use. When <see langword="null"/>, the IV already
        /// on the instance is used, which is whatever <see cref="GenerateIV"/> last set.
        /// </param>
        /// <returns>A transform the caller disposes.</returns>
        /// <remarks>
        /// Encryption and decryption are the same operation for a stream cipher, so
        /// <see cref="CreateEncryptor"/> forwards here and the two differ
        /// only in name.
        /// </remarks>
        public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[]? rgbIV)
        {
            rgbIV ??= this.IV;
            return new Salsa20CryptoTransform(rgbKey, rgbIV, (int)this.Rounds, this.SkipXor);
        }

        /// <summary>
        /// Creates a transform that encrypts with the given key and IV.
        /// </summary>
        /// <param name="rgbKey">The secret key to use for the symmetric algorithm.</param>
        /// <param name="rgbIV">
        /// The initialization vector to use. When <see langword="null"/>, the IV already
        /// on the instance is used.
        /// </param>
        /// <returns>A transform the caller disposes.</returns>
        /// <remarks>
        /// The analyzer that reports this and <see cref="CreateDecryptor"/>
        /// as identical implementations is suppressed, with the reason being that they are
        /// required to differ in name by <see cref="SymmetricAlgorithm"/>, and that a
        /// stream cipher genuinely applies the same transform in both directions. The two
        /// members exist because callers, and the platform's own types, ask for them by
        /// name.
        /// </remarks>
        public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[]? rgbIV)
            => this.CreateDecryptor(rgbKey, rgbIV);

        /// <summary>
        /// Replaces the IV with a fresh random 8 byte nonce.
        /// </summary>
        public override void GenerateIV()
        {
            this.rng ??= new Csrng();
            this.IV = GetRandomBytes(this.rng, this.BlockSize / 8);
        }

        /// <summary>
        /// Replaces the key with a fresh random 32 bytes.
        /// </summary>
        public override void GenerateKey()
        {
            this.rng ??= new Csrng();
            this.Key = GetRandomBytes(this.rng, this.KeySize / 8);
        }

        private static byte[] GetRandomBytes(RandomNumberGenerator rng, int byteCount)
        {
            byte[] bytes = new byte[byteCount];
            rng.GetBytes(bytes);
            return bytes;
        }

        private class Salsa20CryptoTransform : ICryptoTransform
        {
            // https://dotnetfiddle.net/Bh4ijW
            private static readonly uint[] sigma = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574];

            private static readonly uint[] tau = [0x61707865, 0x3120646E, 0x79626D36, 0x6B206574];

            private readonly byte[] bitSet = new byte[64];

            private readonly uint[] state;

            private readonly uint[] stateBuffer = new uint[16];

            private readonly bool skipXor;

            private readonly int rounds;

            private bool isDisposed;

            private bool counterExhausted;

            private int bytesRemaining;

            public Salsa20CryptoTransform(byte[] key, byte[] iv, int rounds, bool skipXor)
            {
                Salsa20Core.ValidateRounds(rounds);
                this.state = CreateState(key, iv);
                this.rounds = rounds;
                this.skipXor = skipXor;
            }

            ~Salsa20CryptoTransform()
            {
                this.Dispose(false);
            }

            public bool CanReuseTransform
            {
                get
                {
                    return false;
                }
            }

            public bool CanTransformMultipleBlocks
            {
                get
                {
                    return true;
                }
            }

            public int InputBlockSize
            {
                get
                {
                    return 64;
                }
            }

            public int OutputBlockSize
            {
                get
                {
                    return 64;
                }
            }

            public void Dispose()
            {
                this.Dispose(true);
                GC.SuppressFinalize(this);
            }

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
                                "Salsa20 cannot reuse a nonce after the block counter is exhausted.");
                        }

                        this.counterExhausted = AddRotateXor(
                            this.rounds,
                            this.state,
                            this.stateBuffer,
                            this.bitSet);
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

            public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
            {
                this.CheckDisposed();

                byte[] output = new byte[inputCount];
                this.TransformBlock(inputBuffer, inputOffset, inputCount, output, 0);
                return output;
            }

            protected virtual void Dispose(bool isDisposing)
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

            private static bool AddRotateXor(int rounds, uint[] state, uint[] buffer, byte[] output)
            {
                Salsa20Core.Permute(rounds, state, buffer);

                for (int i = 0; i < 16; i++)
                {
                    buffer[i] += state[i];
                    var index = i << 2;
                    var value = buffer[i];

                    output[index] = (byte)value;
                    output[index + 1] = (byte)(value >> 8);
                    output[index + 2] = (byte)(value >> 16);
                    output[index + 3] = (byte)(value >> 24);
                }

                state[8]++;
                if (state[8] == 0)
                    state[9]++;

                return state[8] == 0 && state[9] == 0;
            }

            private static uint[] CreateState(byte[] key, byte[] iv)
            {
                ArgumentNullException.ThrowIfNull(key);
                ArgumentNullException.ThrowIfNull(iv);

                if (key.Length is not (16 or 32))
                {
                    throw new CryptographicException("Salsa20 requires a 16 or 32 byte key.");
                }

                if (iv.Length != 8)
                {
                    throw new ArgumentException("Salsa20 requires an 8 byte nonce.", nameof(iv));
                }

                int offset = key.Length - 16;
                uint[] expand = key.Length == 32 ? sigma : tau;
                uint[] state = new uint[16];

                var keySpan = key.AsSpan();
                var ivSpan = iv.AsSpan();

                // key
                state[1] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(0, 4));
                state[2] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(4, 4));
                state[3] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(8, 4));
                state[4] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(12, 4));

                // key offset
                state[11] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset, 4));
                state[12] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 4, 4));
                state[13] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 8, 4));
                state[14] = BinaryPrimitives.ReadUInt32LittleEndian(keySpan.Slice(offset + 12, 4));

                // sigma / tau
                state[0] = expand[0];
                state[5] = expand[1];
                state[10] = expand[2];
                state[15] = expand[3];

                state[6] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(0, 4));
                state[7] = BinaryPrimitives.ReadUInt32LittleEndian(ivSpan.Slice(4, 4));
                state[8] = 0;
                state[9] = 0;

                return state;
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
                        "Salsa20 cannot reuse a nonce after the block counter is exhausted.");
                }
            }

            private UInt128 GetRemainingBlocks()
            {
                var counter = ((UInt128)this.state[9] << 32) | this.state[8];
                return ((UInt128)ulong.MaxValue - counter) + 1;
            }

            private void CheckDisposed()
            {
                ObjectDisposedException.ThrowIf(this.isDisposed, this);
            }
        }
    }

    /// <summary>
    /// The Salsa20 permutation, shared by the stream transform and scrypt's Salsa20/8.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The permutation is scalar. A <c>Vector128&lt;T&gt;</c> form was measured and was
    /// slower than this code for both Salsa20/20 and Salsa20/8, so the faster scalar
    /// form is the one kept. The measurement is recorded in
    /// <c>StreamCipherBenchmarkTests</c>.
    /// </para>
    /// <para>
    /// <see cref="Permute"/> writes the raw permutation; the caller adds the input state
    /// back, which is what the Salsa20 block function specifies.
    /// </para>
    /// </remarks>
    internal static class Salsa20Core
    {
        /// <summary>
        /// Writes the raw Salsa20 permutation of <paramref name="input"/> to
        /// <paramref name="output"/>. The caller adds the input words back.
        /// </summary>
        /// <param name="rounds">The number of rounds the permutation runs.</param>
        /// <param name="input">The 16 word input state.</param>
        /// <param name="output">The 16 word array that receives the permuted state.</param>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="rounds"/> is not 8, 10, 12 or 20.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="input"/> or <paramref name="output"/> has fewer than 16 words.
        /// </exception>
        internal static void Permute(int rounds, ReadOnlySpan<uint> input, Span<uint> output)
        {
            ValidateRounds(rounds);

            if (input.Length < 16)
            {
                throw new ArgumentException("The Salsa20 state must have 16 words.", nameof(input));
            }

            if (output.Length < 16)
            {
                throw new ArgumentException("The Salsa20 output must have 16 words.", nameof(output));
            }

            input[..16].CopyTo(output);

            for (var round = 0; round < rounds; round += 2)
            {
                output[4] ^= BitOperations.RotateLeft(output[0] + output[12], 7);
                output[8] ^= BitOperations.RotateLeft(output[4] + output[0], 9);
                output[12] ^= BitOperations.RotateLeft(output[8] + output[4], 13);
                output[0] ^= BitOperations.RotateLeft(output[12] + output[8], 18);

                output[9] ^= BitOperations.RotateLeft(output[5] + output[1], 7);
                output[13] ^= BitOperations.RotateLeft(output[9] + output[5], 9);
                output[1] ^= BitOperations.RotateLeft(output[13] + output[9], 13);
                output[5] ^= BitOperations.RotateLeft(output[1] + output[13], 18);

                output[14] ^= BitOperations.RotateLeft(output[10] + output[6], 7);
                output[2] ^= BitOperations.RotateLeft(output[14] + output[10], 9);
                output[6] ^= BitOperations.RotateLeft(output[2] + output[14], 13);
                output[10] ^= BitOperations.RotateLeft(output[6] + output[2], 18);

                output[3] ^= BitOperations.RotateLeft(output[15] + output[11], 7);
                output[7] ^= BitOperations.RotateLeft(output[3] + output[15], 9);
                output[11] ^= BitOperations.RotateLeft(output[7] + output[3], 13);
                output[15] ^= BitOperations.RotateLeft(output[11] + output[7], 18);

                output[1] ^= BitOperations.RotateLeft(output[0] + output[3], 7);
                output[2] ^= BitOperations.RotateLeft(output[1] + output[0], 9);
                output[3] ^= BitOperations.RotateLeft(output[2] + output[1], 13);
                output[0] ^= BitOperations.RotateLeft(output[3] + output[2], 18);

                output[6] ^= BitOperations.RotateLeft(output[5] + output[4], 7);
                output[7] ^= BitOperations.RotateLeft(output[6] + output[5], 9);
                output[4] ^= BitOperations.RotateLeft(output[7] + output[6], 13);
                output[5] ^= BitOperations.RotateLeft(output[4] + output[7], 18);

                output[11] ^= BitOperations.RotateLeft(output[10] + output[9], 7);
                output[8] ^= BitOperations.RotateLeft(output[11] + output[10], 9);
                output[9] ^= BitOperations.RotateLeft(output[8] + output[11], 13);
                output[10] ^= BitOperations.RotateLeft(output[9] + output[8], 18);

                output[12] ^= BitOperations.RotateLeft(output[15] + output[14], 7);
                output[13] ^= BitOperations.RotateLeft(output[12] + output[15], 9);
                output[14] ^= BitOperations.RotateLeft(output[13] + output[12], 13);
                output[15] ^= BitOperations.RotateLeft(output[14] + output[13], 18);
            }
        }

        /// <summary>
        /// Rejects a round count that the <see cref="SalsaRounds"/> enum does not define.
        /// </summary>
        /// <param name="rounds">The number of rounds the permutation is asked to run.</param>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="rounds"/> is not 8, 10, 12 or 20.
        /// </exception>
        internal static void ValidateRounds(int rounds)
        {
            if (rounds is not (8 or 10 or 12 or 20))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(rounds),
                    rounds,
                    "Salsa20 rounds must be 8, 10, 12 or 20.");
            }
        }
    }
}
