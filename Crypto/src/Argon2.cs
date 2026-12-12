using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides Argon2 key derivation helpers.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var parameters = new Argon2Parameters
    /// {
    ///     MemorySizeKiB = 8192,
    ///     Iterations = 2,
    ///     DegreeOfParallelism = 1,
    ///     TagLength = 32,
    /// };
    /// var key = Argon2.DeriveKey("password"u8, "1234567890123456"u8, parameters);
    /// Assert.Equal(32, key.Length);
    /// </code>
    /// </example>
    /// </remarks>
    public static class Argon2
    {
        private const int Version = 0x13;
        private const int SyncPoints = 4;
        private const int BlockBytes = 1024;
        private const int BlockWords = 128;

        /// <summary>
        /// Derives key material from a password and salt using Argon2.
        /// </summary>
        /// <param name="password">The password bytes.</param>
        /// <param name="salt">The salt bytes.</param>
        /// <param name="parameters">The derivation parameters.</param>
        /// <returns>The derived key bytes.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var parameters = new Argon2Parameters
        /// {
        ///     MemorySizeKiB = 8192,
        ///     Iterations = 2,
        ///     DegreeOfParallelism = 1,
        ///     TagLength = 32,
        /// };
        /// var key = Argon2.DeriveKey("password"u8, "1234567890123456"u8, parameters);
        /// Assert.Equal(32, key.Length);
        /// </code>
        /// </example>
        /// </remarks>
        public static byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2Parameters parameters)
            => DeriveKeyCore(password, salt, parameters, legacyAddressRefresh: false);

        /// <summary>Reproduces the pre-fix address schedule for migration only.</summary>
        /// <param name="password">The input password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="parameters">The derivation parameters.</param>
        /// <returns>The legacy-derived key.</returns>
        internal static byte[] DeriveLegacyKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2Parameters parameters)
            => DeriveKeyCore(password, salt, parameters, legacyAddressRefresh: true);

        private static byte[] DeriveKeyCore(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2Parameters parameters, bool legacyAddressRefresh)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            Validate(parameters, password, salt);

            var lanes = parameters.DegreeOfParallelism;
            var laneMultiple = CryptographicSize.Multiply(SyncPoints, lanes, nameof(parameters.DegreeOfParallelism));
            var memoryBlocks = parameters.MemorySizeKiB / laneMultiple * laneMultiple;
            var laneLength = memoryBlocks / lanes;
            var segmentLength = laneLength / SyncPoints;
            var memoryWords = CryptographicSize.Multiply(memoryBlocks, BlockWords, nameof(parameters.MemorySizeKiB));
            ulong[]? memory = null;
            byte[]? h0 = null;

            try
            {
                memory = new ulong[memoryWords];
                h0 = InitialHash(password, salt, parameters, memoryBlocks);

                InitializeMemory(memory, h0, lanes, laneLength);
                FillMemory(memory, lanes, laneLength, segmentLength, parameters, legacyAddressRefresh);
                return Finalize(memory, lanes, laneLength, parameters.TagLength);
            }
            finally
            {
                if (h0 is not null)
                {
                    CryptographicOperations.ZeroMemory(h0);
                }

                if (memory is not null)
                {
                    CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(memory.AsSpan()));
                }
            }
        }

        private static void Validate(Argon2Parameters parameters, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt)
        {
            if (!Enum.IsDefined(parameters.Variant))
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Unsupported Argon2 variant.");
            }

            if (parameters.Iterations < 1 || parameters.MaximumIterations < 1 ||
                parameters.Iterations > parameters.MaximumIterations)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Iterations exceed the configured limit.");
            }

            if (parameters.DegreeOfParallelism < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Degree of parallelism must be positive.");
            }

            var minimumMemorySize = CryptographicSize.Multiply(8, parameters.DegreeOfParallelism, nameof(parameters.DegreeOfParallelism));

            if (parameters.MemorySizeKiB < minimumMemorySize)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Memory size must be at least 8 KiB per lane.");
            }

            if (parameters.MaximumMemorySizeKiB < minimumMemorySize ||
                parameters.MemorySizeKiB > parameters.MaximumMemorySizeKiB)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Memory size exceeds the configured limit.");
            }

            if (parameters.TagLength < 4 || parameters.MaximumTagLength < 4 ||
                parameters.TagLength > parameters.MaximumTagLength)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "Tag length exceeds the configured limit.");
            }

            if (salt.IsEmpty)
            {
                throw new ArgumentException("Salt must not be empty.", nameof(salt));
            }

            if (parameters.MaximumInputBytes < 1 ||
                password.Length > parameters.MaximumInputBytes ||
                salt.Length > parameters.MaximumInputBytes ||
                parameters.AssociatedDataLength > parameters.MaximumInputBytes ||
                parameters.KnownSecretLength > parameters.MaximumInputBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "An input exceeds the configured input limit.");
            }
        }

        private static byte[] InitialHash(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            Argon2Parameters parameters,
            int memoryBlocks)
        {
            byte[]? associatedData = null;
            byte[]? knownSecret = null;
            try
            {
                associatedData = parameters.AssociatedData;
                knownSecret = parameters.KnownSecret;
                var length = CryptographicSize.Add(10 * sizeof(int), password.Length, nameof(password));
                length = CryptographicSize.Add(length, salt.Length, nameof(salt));
                length = CryptographicSize.Add(length, knownSecret.Length, nameof(parameters));
                length = CryptographicSize.Add(length, associatedData.Length, nameof(parameters));
                var input = new byte[length];

                try
                {
                    var offset = 0;

                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), parameters.DegreeOfParallelism);
                    offset += sizeof(int);
                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), parameters.TagLength);
                    offset += sizeof(int);
                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), memoryBlocks);
                    offset += sizeof(int);
                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), parameters.Iterations);
                    offset += sizeof(int);
                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), Version);
                    offset += sizeof(int);
                    BinaryPrimitives.WriteInt32LittleEndian(input.AsSpan(offset), (int)parameters.Variant);
                    offset += sizeof(int);
                    offset = WriteLengthPrefixed(password, input, offset);
                    offset = WriteLengthPrefixed(salt, input, offset);
                    offset = WriteLengthPrefixed(knownSecret, input, offset);
                    WriteLengthPrefixed(associatedData, input, offset);

                    using var blake = new Blake2B();
                    return blake.ComputeHash(input);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(input);
                }
            }
            finally
            {
                if (associatedData is not null)
                    CryptographicOperations.ZeroMemory(associatedData);
                if (knownSecret is not null)
                    CryptographicOperations.ZeroMemory(knownSecret);
            }
        }

        private static int WriteLengthPrefixed(ReadOnlySpan<byte> value, byte[] destination, int offset)
        {
            BinaryPrimitives.WriteInt32LittleEndian(destination.AsSpan(offset), value.Length);
            offset += sizeof(int);
            value.CopyTo(destination.AsSpan(offset));
            return offset + value.Length;
        }

        private static void InitializeMemory(ulong[] memory, byte[] h0, int lanes, int laneLength)
        {
            var blockInputLength = CryptographicSize.Add(h0.Length, 2 * sizeof(int), nameof(h0));
            var blockInput = new byte[blockInputLength];

            try
            {
                h0.CopyTo(blockInput.AsSpan());

                for (var lane = 0; lane < lanes; lane++)
                {
                    BinaryPrimitives.WriteInt32LittleEndian(blockInput.AsSpan(h0.Length), 0);
                    BinaryPrimitives.WriteInt32LittleEndian(blockInput.AsSpan(h0.Length + sizeof(int)), lane);
                    LoadHashBlock(blockInput, memory, (lane * laneLength) + 0);

                    BinaryPrimitives.WriteInt32LittleEndian(blockInput.AsSpan(h0.Length), 1);
                    BinaryPrimitives.WriteInt32LittleEndian(blockInput.AsSpan(h0.Length + sizeof(int)), lane);
                    LoadHashBlock(blockInput, memory, (lane * laneLength) + 1);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blockInput);
            }
        }

        private static void LoadHashBlock(byte[] input, ulong[] memory, int blockIndex)
        {
            var block = Hash(input, BlockBytes);

            try
            {
                LoadBlock(block, memory, blockIndex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(block);
            }
        }

        private static void FillMemory(ulong[] memory, int lanes, int laneLength, int segmentLength, Argon2Parameters parameters, bool legacyAddressRefresh)
        {
            var zero = new ulong[BlockWords];
            var inputBlock = new ulong[BlockWords];
            var addressBlock = new ulong[BlockWords];

            try
            {
                for (var pass = 0; pass < parameters.Iterations; pass++)
                {
                    for (var slice = 0; slice < SyncPoints; slice++)
                    {
                        for (var lane = 0; lane < lanes; lane++)
                        {
                            FillSegment(
                                memory,
                                zero,
                                inputBlock,
                                addressBlock,
                                lane,
                                slice,
                                pass,
                                lanes,
                                laneLength,
                                segmentLength,
                                parameters,
                                legacyAddressRefresh);
                        }
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(zero.AsSpan()));
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(inputBlock.AsSpan()));
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(addressBlock.AsSpan()));
            }
        }

        private static void FillSegment(
            ulong[] memory,
            ulong[] zero,
            ulong[] inputBlock,
            ulong[] addressBlock,
            int lane,
            int slice,
            int pass,
            int lanes,
            int laneLength,
            int segmentLength,
            Argon2Parameters parameters,
            bool legacyAddressRefresh)
        {
            var startIndex = pass == 0 && slice == 0 ? 2 : 0;
            var useDataIndependentAddressing = parameters.Variant == Argon2Variant.Argon2i
                || (parameters.Variant == Argon2Variant.Argon2id && pass == 0 && slice < 2);

            if (useDataIndependentAddressing)
            {
                InitializeAddressInput(
                    inputBlock,
                    pass,
                    lane,
                    slice,
                    lanes * laneLength,
                    parameters.Iterations,
                    parameters.Variant);
            }

            for (var index = startIndex; index < segmentLength; index++)
            {
                ulong pseudoRandom;
                if (useDataIndependentAddressing)
                {
                    // The first segment starts at block two, but address blocks
                    // are indexed by the absolute position within the segment.
                    if (legacyAddressRefresh ? (index - startIndex) % BlockWords == 0 : index == startIndex || index % BlockWords == 0)
                    {
                        inputBlock[6]++;
                        Compress(zero, inputBlock, addressBlock);
                        Compress(zero, addressBlock, addressBlock);
                    }

                    pseudoRandom = addressBlock[index % BlockWords];
                }
                else
                {
                    var currentColumn = (slice * segmentLength) + index;
                    var previousColumn = currentColumn == 0 ? laneLength - 1 : currentColumn - 1;
                    pseudoRandom = memory[BlockOffset((lane * laneLength) + previousColumn)];
                }

                FillBlock(memory, lane, slice, pass, index, lanes, laneLength, segmentLength, pseudoRandom);
            }
        }

        private static void InitializeAddressInput(
            ulong[] inputBlock,
            int pass,
            int lane,
            int slice,
            int memoryBlocks,
            int iterations,
            Argon2Variant variant)
        {
            Array.Clear(inputBlock);
            inputBlock[0] = (ulong)pass;
            inputBlock[1] = (ulong)lane;
            inputBlock[2] = (ulong)slice;
            inputBlock[3] = (ulong)memoryBlocks;
            inputBlock[4] = (ulong)iterations;
            inputBlock[5] = (ulong)variant;
        }

        private static void FillBlock(
            ulong[] memory,
            int lane,
            int slice,
            int pass,
            int index,
            int lanes,
            int laneLength,
            int segmentLength,
            ulong pseudoRandom)
        {
            var currentColumn = (slice * segmentLength) + index;
            var previousColumn = currentColumn == 0 ? laneLength - 1 : currentColumn - 1;
            var referenceLane = pass == 0 && slice == 0
                ? lane
                : (int)((pseudoRandom >> 32) % (uint)lanes);
            var referenceColumn = GetReferenceColumn(pseudoRandom, referenceLane == lane, pass, slice, index, laneLength, segmentLength);
            var previousBlock = (lane * laneLength) + previousColumn;
            var referenceBlock = (referenceLane * laneLength) + referenceColumn;
            var currentBlock = (lane * laneLength) + currentColumn;

            Compress(memory, previousBlock, referenceBlock, currentBlock, pass != 0);
        }

        private static int GetReferenceColumn(
            ulong pseudoRandom,
            bool sameLane,
            int pass,
            int slice,
            int index,
            int laneLength,
            int segmentLength)
        {
            var referenceAreaSize = GetReferenceAreaSize(sameLane, pass, slice, index, laneLength, segmentLength);
            var relativePosition = pseudoRandom & uint.MaxValue;
            relativePosition = (relativePosition * relativePosition) >> 32;
            relativePosition = (ulong)referenceAreaSize - 1
                - (((ulong)referenceAreaSize * relativePosition) >> 32);

            var startPosition = pass != 0 && slice != SyncPoints - 1 ? (slice + 1) * segmentLength : 0;
            return (int)(((ulong)startPosition + relativePosition) % (ulong)laneLength);
        }

        private static int GetReferenceAreaSize(bool sameLane, int pass, int slice, int index, int laneLength, int segmentLength)
        {
            if (pass == 0)
            {
                if (slice == 0)
                {
                    return index - 1;
                }

                return sameLane
                    ? (slice * segmentLength) + index - 1
                    : (slice * segmentLength) + (index == 0 ? -1 : 0);
            }

            return sameLane
                ? laneLength - segmentLength + index - 1
                : laneLength - segmentLength + (index == 0 ? -1 : 0);
        }

        private static byte[] Finalize(ulong[] memory, int lanes, int laneLength, int tagLength)
        {
            var finalBlock = new ulong[BlockWords];
            var bytes = new byte[BlockBytes];

            try
            {
                for (var lane = 0; lane < lanes; lane++)
                {
                    XorBlock(memory, (lane * laneLength) + laneLength - 1, finalBlock);
                }

                StoreBlock(finalBlock, bytes);
                return Hash(bytes, tagLength);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(finalBlock.AsSpan()));
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        private static byte[] Hash(ReadOnlySpan<byte> input, int outputLength)
        {
            var firstInputLength = CryptographicSize.Add(input.Length, sizeof(int), nameof(input));
            var firstInput = new byte[firstInputLength];
            byte[]? current = null;
            byte[]? result = null;
            byte[]? lastHash = null;

            try
            {
                BinaryPrimitives.WriteInt32LittleEndian(firstInput, outputLength);
                input.CopyTo(firstInput.AsSpan(sizeof(int)));
                if (outputLength <= 64)
                {
                    using var blake = new Blake2B(outputLength);
                    return blake.ComputeHash(firstInput);
                }

                result = new byte[outputLength];
                using var first = new Blake2B();
                current = first.ComputeHash(firstInput);
                current.AsSpan(0, 32).CopyTo(result);
                var bytesWritten = 32;
                var remaining = outputLength - bytesWritten;

                while (remaining > 64)
                {
                    using var blake = new Blake2B();
                    var next = blake.ComputeHash(current);
                    CryptographicOperations.ZeroMemory(current);
                    current = next;
                    current.AsSpan(0, 32).CopyTo(result.AsSpan(bytesWritten));
                    bytesWritten += 32;
                    remaining -= 32;
                }

                using var last = new Blake2B(remaining);
                lastHash = last.ComputeHash(current);
                lastHash.CopyTo(result.AsSpan(bytesWritten));
                var output = result;
                result = null;
                return output;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(firstInput);

                if (current is not null)
                {
                    CryptographicOperations.ZeroMemory(current);
                }

                if (result is not null)
                    CryptographicOperations.ZeroMemory(result);
                if (lastHash is not null)
                    CryptographicOperations.ZeroMemory(lastHash);
            }
        }

        private static void Compress(ulong[] memory, int leftBlock, int rightBlock, int destinationBlock, bool xorWithDestination)
        {
            var input = new ulong[BlockWords];
            var output = new ulong[BlockWords];
            try
            {
                var leftOffset = BlockOffset(leftBlock);
                var rightOffset = BlockOffset(rightBlock);

                for (var i = 0; i < BlockWords; i++)
                    input[i] = memory[leftOffset + i] ^ memory[rightOffset + i];

                Compress(input, output);
                var destinationOffset = BlockOffset(destinationBlock);
                for (var i = 0; i < BlockWords; i++)
                {
                    var value = output[i];
                    memory[destinationOffset + i] = xorWithDestination
                        ? memory[destinationOffset + i] ^ value
                        : value;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(input.AsSpan()));
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(output.AsSpan()));
            }
        }

        private static void Compress(ulong[] left, ulong[] right, ulong[] destination)
        {
            Span<ulong> input = stackalloc ulong[BlockWords];
            try
            {
                for (var i = 0; i < BlockWords; i++)
                {
                    input[i] = left[i] ^ right[i];
                    destination[i] = input[i];
                }

                Permute(destination);
                for (var i = 0; i < BlockWords; i++)
                    destination[i] ^= input[i];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(input));
            }
        }

        private static void Compress(ulong[] input, ulong[] destination)
        {
            input.CopyTo(destination.AsSpan());
            Permute(destination);
            for (var i = 0; i < BlockWords; i++)
            {
                destination[i] ^= input[i];
            }
        }

        private static void Permute(ulong[] block)
        {
            for (var row = 0; row < 8; row++)
            {
                Round(block.AsSpan(row * 16, 16));
            }

            Span<ulong> column = stackalloc ulong[16];
            try
            {
                for (var col = 0; col < 8; col++)
                {
                    for (var row = 0; row < 8; row++)
                    {
                        var registerOffset = ((row * 8) + col) * 2;
                        column[row * 2] = block[registerOffset];
                        column[(row * 2) + 1] = block[registerOffset + 1];
                    }

                    Round(column);

                    for (var row = 0; row < 8; row++)
                    {
                        var registerOffset = ((row * 8) + col) * 2;
                        block[registerOffset] = column[row * 2];
                        block[registerOffset + 1] = column[(row * 2) + 1];
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(column));
            }
        }

        private static void Round(Span<ulong> v)
        {
            G(v, 0, 4, 8, 12);
            G(v, 1, 5, 9, 13);
            G(v, 2, 6, 10, 14);
            G(v, 3, 7, 11, 15);
            G(v, 0, 5, 10, 15);
            G(v, 1, 6, 11, 12);
            G(v, 2, 7, 8, 13);
            G(v, 3, 4, 9, 14);
        }

        private static void G(Span<ulong> v, int a, int b, int c, int d)
        {
            v[a] = Add(v[a], v[b]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
            v[c] = Add(v[c], v[d]);
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
            v[a] = Add(v[a], v[b]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] = Add(v[c], v[d]);
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
        }

        private static ulong Add(ulong left, ulong right)
        {
            return left + right + (((ulong)(uint)left * (uint)right) << 1);
        }

        private static int BlockOffset(int blockIndex)
        {
            return blockIndex * BlockWords;
        }

        private static void LoadBlock(byte[] source, ulong[] destination, int blockIndex)
        {
            var offset = BlockOffset(blockIndex);
            for (var i = 0; i < BlockWords; i++)
            {
                destination[offset + i] = BinaryPrimitives.ReadUInt64LittleEndian(
                    source.AsSpan(i * sizeof(ulong)));
            }
        }

        private static void StoreBlock(ulong[] source, byte[] destination)
        {
            for (var i = 0; i < BlockWords; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(destination.AsSpan(i * sizeof(ulong)), source[i]);
            }
        }

        private static void XorBlock(ulong[] memory, int blockIndex, ulong[] destination)
        {
            var offset = BlockOffset(blockIndex);
            for (var i = 0; i < BlockWords; i++)
            {
                destination[i] ^= memory[offset + i];
            }
        }
    }
}
