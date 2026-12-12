using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides RFC 7914 scrypt key derivation.
    /// </summary>
    public static class Scrypt
    {
        private const int SalsaBlockWords = 16;
        private const int SalsaBlockBytes = SalsaBlockWords * sizeof(uint);

        /// <summary>
        /// Derives a key from a secret and salt using scrypt.
        /// </summary>
        /// <param name="secret">The secret from which to derive key material.</param>
        /// <param name="salt">The non-secret salt for the derivation.</param>
        /// <param name="outputLength">The required derived-key length in bytes.</param>
        /// <param name="parameters">The scrypt work and memory limits.</param>
        /// <param name="cancellationToken">The token used to cancel the derivation.</param>
        /// <returns>The derived key material.</returns>
        public static byte[] DeriveKey(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            int outputLength,
            ScryptParameters parameters,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(parameters);

            if (outputLength < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), "The output length must be positive.");
            }

            var effectiveParameters = parameters.Copy();
            ValidateParameters(secret, salt, outputLength, effectiveParameters);
            var output = new byte[outputLength];

            try
            {
                DeriveKey(secret, salt, output, effectiveParameters, cancellationToken);
                return output;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(output);
                throw;
            }
        }

        /// <summary>
        /// Derives a key from a secret and salt using scrypt.
        /// </summary>
        /// <param name="secret">The secret from which to derive key material.</param>
        /// <param name="salt">The non-secret salt for the derivation.</param>
        /// <param name="destination">The destination for the derived key material.</param>
        /// <param name="parameters">The scrypt work and memory limits.</param>
        /// <param name="cancellationToken">The token used to cancel the derivation.</param>
        public static void DeriveKey(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            Span<byte> destination,
            ScryptParameters parameters,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            var effectiveParameters = parameters.Copy();
            var sizes = Validate(secret, salt, destination, effectiveParameters);
            cancellationToken.ThrowIfCancellationRequested();

            byte[]? blocks = null;
            uint[]? state = null;
            uint[]? work = null;
            uint[]? memory = null;
            byte[]? derivedKey = null;

            try
            {
                blocks = Rfc2898DeriveBytes.Pbkdf2(secret, salt, 1, HashAlgorithmName.SHA256, sizes.BlocksLength);
                state = new uint[sizes.BlockWords];
                work = new uint[sizes.BlockWords];
                memory = new uint[sizes.MemoryWords];

                for (var parallelIndex = 0;
                    parallelIndex < effectiveParameters.Parallelization;
                    parallelIndex++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var offset = parallelIndex * sizes.BlockLength;
                    LoadWords(blocks.AsSpan(offset, sizes.BlockLength), state);
                    Romix(
                        state,
                        work,
                        memory,
                        effectiveParameters.Cost,
                        effectiveParameters.BlockSize,
                        cancellationToken);
                    StoreWords(state, blocks.AsSpan(offset, sizes.BlockLength));
                }

                derivedKey = Rfc2898DeriveBytes.Pbkdf2(secret, blocks, 1, HashAlgorithmName.SHA256, destination.Length);
                derivedKey.CopyTo(destination);
            }
            finally
            {
                if (derivedKey is not null)
                {
                    CryptographicOperations.ZeroMemory(derivedKey);
                }

                if (memory is not null)
                {
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(memory.AsSpan()));
                }

                if (work is not null)
                {
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(work.AsSpan()));
                }

                if (state is not null)
                {
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(state.AsSpan()));
                }

                if (blocks is not null)
                {
                    CryptographicOperations.ZeroMemory(blocks);
                }
            }
        }

        private static ScryptSizes Validate(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            Span<byte> destination,
            ScryptParameters parameters)
        {
            if (destination.IsEmpty)
            {
                throw new ArgumentException("The destination must not be empty.", nameof(destination));
            }

            return ValidateParameters(secret, salt, destination.Length, parameters);
        }

        private static ScryptSizes ValidateParameters(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            int outputLength,
            ScryptParameters parameters)
        {
            if (parameters.Cost <= 1 || !BitOperations.IsPow2((uint)parameters.Cost))
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.Cost), "The cost must be a power of two greater than one.");
            }

            if (parameters.BlockSize < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.BlockSize), "The block size must be positive.");
            }

            if (parameters.Parallelization < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.Parallelization), "The parallelization value must be positive.");
            }

            if (parameters.BlockSize == 1 && parameters.Cost >= (1 << 16))
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.Cost), "The cost is outside RFC 7914's range for the block size.");
            }

            if (parameters.MaximumMemoryBytes < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.MaximumMemoryBytes), "The maximum memory limit must be positive.");
            }

            if (parameters.MaximumInputBytes < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.MaximumInputBytes), "The maximum input limit must be positive.");
            }

            if (secret.Length > parameters.MaximumInputBytes ||
                salt.Length > parameters.MaximumInputBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "The secret or salt exceeds the configured input limit.");
            }

            ValidateOutputLength(outputLength, parameters);

            try
            {
                var maximumParallelization = checked(
                    ((long)uint.MaxValue * 32) / (128 * (long)parameters.BlockSize));
                if (parameters.Parallelization > maximumParallelization)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(parameters.Parallelization),
                        "The parallelization value is outside RFC 7914's range.");
                }

                var blockLength = checked(2 * SalsaBlockBytes * parameters.BlockSize);
                var blocksLength = checked(blockLength * parameters.Parallelization);
                var blockWords = checked(blockLength / sizeof(uint));
                var memoryWords = checked(blockWords * parameters.Cost);
                var memoryBytes = checked((long)memoryWords * sizeof(uint));
                var workBytes = checked(
                    memoryBytes
                    + ((long)blockLength * 2)
                    + blocksLength);

                if (workBytes > parameters.MaximumMemoryBytes)
                {
                    throw new ArgumentOutOfRangeException(nameof(parameters), "The scrypt work buffer exceeds the configured memory limit.");
                }

                return new ScryptSizes(blockLength, blocksLength, blockWords, memoryWords);
            }
            catch (OverflowException exception)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), exception, "The scrypt work buffer is too large.");
            }
        }

        private static void ValidateOutputLength(int outputLength, ScryptParameters parameters)
        {
            if (parameters.MaximumOutputBytes < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters.MaximumOutputBytes), "The maximum output limit must be positive.");
            }

            if (outputLength > parameters.MaximumOutputBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), "The output exceeds the configured output limit.");
            }
        }

        private static void Romix(
            uint[] state,
            uint[] work,
            uint[] memory,
            int cost,
            int blockSize,
            CancellationToken cancellationToken)
        {
            var blockWords = state.Length;

            for (var index = 0; index < cost; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                state.CopyTo(memory.AsSpan(index * blockWords, blockWords));
                BlockMix(state, work, blockSize);
            }

            var mask = (uint)(cost - 1);
            for (var index = 0; index < cost; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var integerIndex = ((2 * blockSize) - 1) * SalsaBlockWords;
                var selectedIndex = (int)(state[integerIndex] & mask);
                Xor(state, memory.AsSpan(selectedIndex * blockWords, blockWords));
                BlockMix(state, work, blockSize);
            }
        }

        private static void BlockMix(uint[] state, uint[] work, int blockSize)
        {
            var expectedWordCount = 2 * blockSize * SalsaBlockWords;
            if (state.Length != expectedWordCount || work.Length != expectedWordCount)
            {
                throw new CryptographicException("The scrypt block state has an invalid length.");
            }

            Span<uint> salsaState = stackalloc uint[SalsaBlockWords];
            state.AsSpan(((2 * blockSize) - 1) * SalsaBlockWords, SalsaBlockWords).CopyTo(salsaState);

            for (var index = 0; index < 2 * blockSize; index++)
            {
                var stateBlock = state.AsSpan(index * SalsaBlockWords, SalsaBlockWords);
                Xor(salsaState, stateBlock);
                Salsa208(salsaState);
                salsaState.CopyTo(work.AsSpan(index * SalsaBlockWords, SalsaBlockWords));
            }

            for (var index = 0; index < blockSize; index++)
            {
                work.AsSpan(2 * index * SalsaBlockWords, SalsaBlockWords).CopyTo(
                    state.AsSpan(index * SalsaBlockWords, SalsaBlockWords));
                work.AsSpan(((2 * index) + 1) * SalsaBlockWords, SalsaBlockWords).CopyTo(
                    state.AsSpan((index + blockSize) * SalsaBlockWords, SalsaBlockWords));
            }

            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(salsaState));
        }

        private static void Salsa208(Span<uint> state)
        {
            Span<uint> working = stackalloc uint[SalsaBlockWords];

            Salsa20Core.Permute(8, state, working);

            for (var index = 0; index < SalsaBlockWords; index++)
            {
                state[index] += working[index];
            }

            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(working));
        }

        private static void LoadWords(ReadOnlySpan<byte> source, Span<uint> destination)
        {
            for (var index = 0; index < destination.Length; index++)
            {
                destination[index] = BinaryPrimitives.ReadUInt32LittleEndian(
                    source.Slice(index * sizeof(uint), sizeof(uint)));
            }
        }

        private static void StoreWords(ReadOnlySpan<uint> source, Span<byte> destination)
        {
            for (var index = 0; index < source.Length; index++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(index * sizeof(uint), sizeof(uint)), source[index]);
            }
        }

        private static void Xor(Span<uint> target, ReadOnlySpan<uint> source)
        {
            for (var index = 0; index < target.Length; index++)
            {
                target[index] ^= source[index];
            }
        }

        private readonly record struct ScryptSizes(int BlockLength, int BlocksLength, int BlockWords, int MemoryWords);
    }
}
