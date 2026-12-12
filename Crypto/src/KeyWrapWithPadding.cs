using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// AES Key Wrap with Padding, RFC 5649: key wrapping for key material whose
    /// length is not a multiple of the 8 byte semiblock.
    /// </summary>
    /// <remarks>
    /// The class is internal because the public surface is <see cref="KeyWrap"/>,
    /// which also offers the unpadded RFC 3394 form. Both share this implementation so
    /// the two forms cannot drift apart.
    /// </remarks>
    internal static class KeyWrapWithPadding
    {
        private const int BlockSize = 8;

        private static ReadOnlySpan<byte> AlternativeInitialValuePrefix =>
            [0xa6, 0x59, 0x59, 0xa6];

        /// <summary>
        /// Wraps key data with AES Key Wrap with Padding, RFC 5649 section 3.
        /// </summary>
        /// <param name="keyEncryptionKey">The key encryption key, 16, 24 or 32 bytes.</param>
        /// <param name="keyData">The key data to wrap, which may be any non-empty length.</param>
        /// <returns>
        /// A new array holding the alternate initial value, the padded key data and
        /// zero padding. Its length is the key data length rounded up to a multiple of
        /// eight, plus eight.
        /// </returns>
        /// <remarks>
        /// The output carries the original key data length in the alternate initial
        /// value, so <see cref="TryUnwrap"/> can tell a short key from a padded one.
        /// </remarks>
        public static byte[] Wrap(ReadOnlySpan<byte> keyEncryptionKey, ReadOnlySpan<byte> keyData)
        {
            var paddedLength = ((keyData.Length + (BlockSize - 1)) / BlockSize) * BlockSize;
            var wrapped = new byte[paddedLength + BlockSize];
            var state = new byte[16];
            var keyCopy = keyEncryptionKey.ToArray();

            try
            {
                AlternativeInitialValuePrefix.CopyTo(wrapped);
                BinaryPrimitives.WriteUInt32BigEndian(wrapped.AsSpan(4), (uint)keyData.Length);
                keyData.CopyTo(wrapped.AsSpan(BlockSize));

                using var aes = CreateAes(keyCopy);
                using var encryptor = aes.CreateEncryptor();

                if (paddedLength == BlockSize)
                {
                    encryptor.TransformBlock(wrapped, 0, state.Length, state, 0);
                    state.CopyTo(wrapped, 0);
                    return wrapped;
                }

                var blockCount = paddedLength / BlockSize;

                for (var round = 0; round < 6; round++)
                {
                    for (var block = 1; block <= blockCount; block++)
                    {
                        var offset = block * BlockSize;
                        wrapped.AsSpan(0, BlockSize).CopyTo(state);
                        wrapped.AsSpan(offset, BlockSize).CopyTo(state.AsSpan(BlockSize));
                        encryptor.TransformBlock(state, 0, state.Length, state, 0);

                        var roundValue = BinaryPrimitives.ReadUInt64BigEndian(state)
                            ^ checked((ulong)((blockCount * round) + block));
                        BinaryPrimitives.WriteUInt64BigEndian(state, roundValue);
                        state.AsSpan(0, BlockSize).CopyTo(wrapped);
                        state.AsSpan(BlockSize, BlockSize).CopyTo(wrapped.AsSpan(offset));
                    }
                }

                return wrapped;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(wrapped);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyCopy);
                CryptographicOperations.ZeroMemory(state);
            }
        }

        /// <summary>
        /// Unwraps key data produced by <see cref="Wrap"/>, and reports whether it was
        /// valid.
        /// </summary>
        /// <param name="keyEncryptionKey">The key encryption key, 16, 24 or 32 bytes.</param>
        /// <param name="wrappedKeyData">The wrapped form, as produced by <see cref="Wrap"/>.</param>
        /// <param name="keyData">
        /// Receives the unwrapped key data on success, and an empty array on failure.
        /// </param>
        /// <returns><see langword="true"/> when the input was a valid wrapping.</returns>
        /// <remarks>
        /// <para>
        /// Validity is decided by the alternate initial value and by the padding, both
        /// checked in fixed time. A wrong key produces a wrong initial value, so the
        /// usual outcome of the wrong key is <see langword="false"/> rather than an
        /// exception: the failure is indistinguishable from tampering, which is the
        /// property a wrapping format is supposed to have.
        /// </para>
        /// <para>
        /// The member does not distinguish the two failure modes, so a caller that is
        /// validating a stored wrapping should treat <see langword="false"/> as "this
        /// value is not usable" and not as evidence of tampering.
        /// </para>
        /// </remarks>
        public static bool TryUnwrap(ReadOnlySpan<byte> keyEncryptionKey, ReadOnlySpan<byte> wrappedKeyData, out byte[] keyData)
        {
            var padded = new byte[wrappedKeyData.Length - BlockSize];
            var initialValue = new byte[BlockSize];
            var state = new byte[16];
            var keyCopy = keyEncryptionKey.ToArray();

            try
            {
                using var aes = CreateAes(keyCopy);
                using var decryptor = aes.CreateDecryptor();

                if (padded.Length == BlockSize)
                {
                    wrappedKeyData.CopyTo(state);
                    decryptor.TransformBlock(state, 0, state.Length, state, 0);
                    state.AsSpan(0, BlockSize).CopyTo(initialValue);
                    state.AsSpan(BlockSize, BlockSize).CopyTo(padded);
                }
                else
                {
                    wrappedKeyData.Slice(0, BlockSize).CopyTo(initialValue);
                    wrappedKeyData.Slice(BlockSize).CopyTo(padded);
                    var blockCount = padded.Length / BlockSize;

                    for (var round = 5; round >= 0; round--)
                    {
                        for (var block = blockCount; block >= 1; block--)
                        {
                            var offset = (block - 1) * BlockSize;
                            initialValue.CopyTo(state, 0);
                            padded.AsSpan(offset, BlockSize).CopyTo(state.AsSpan(BlockSize));
                            var roundValue = BinaryPrimitives.ReadUInt64BigEndian(state)
                                ^ checked((ulong)((blockCount * round) + block));
                            BinaryPrimitives.WriteUInt64BigEndian(state, roundValue);
                            decryptor.TransformBlock(state, 0, state.Length, state, 0);

                            state.AsSpan(0, BlockSize).CopyTo(initialValue);
                            state.AsSpan(BlockSize, BlockSize).CopyTo(padded.AsSpan(offset));
                        }
                    }
                }

                if (!HasValidAlternativeInitialValue(initialValue, padded))
                {
                    CryptographicOperations.ZeroMemory(padded);
                    keyData = [];
                    return false;
                }

                var messageLength = (int)BinaryPrimitives.ReadUInt32BigEndian(initialValue.AsSpan(4));
                keyData = padded.AsSpan(0, messageLength).ToArray();
                CryptographicOperations.ZeroMemory(padded);
                return true;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(padded);
                keyData = [];
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(initialValue);
                CryptographicOperations.ZeroMemory(keyCopy);
                CryptographicOperations.ZeroMemory(state);
            }
        }

        private static bool HasValidAlternativeInitialValue(ReadOnlySpan<byte> initialValue, ReadOnlySpan<byte> padded)
        {
            var messageLength = (int)BinaryPrimitives.ReadUInt32BigEndian(initialValue.Slice(4));
            var minimumLength = padded.Length - (BlockSize - 1);

            if (!CryptographicOperations.FixedTimeEquals(initialValue.Slice(0, 4), AlternativeInitialValuePrefix) ||
                messageLength < minimumLength || messageLength > padded.Length)
            {
                return false;
            }

            var nonZeroPadding = 0;

            for (var index = messageLength; index < padded.Length; index++)
            {
                nonZeroPadding |= padded[index];
            }

            return nonZeroPadding == 0;
        }

        private static Aes CreateAes(byte[] keyEncryptionKey)
        {
            var aes = Aes.Create();

            try
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = keyEncryptionKey;
                return aes;
            }
            catch
            {
                aes.Dispose();
                throw;
            }
        }
    }
}
