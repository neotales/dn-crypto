using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Wraps key material with algorithms selected through <see cref="KeyWrapAlgorithm"/>.
    /// </summary>
    public static class KeyWrap
    {
        private const int BlockSize = 8;
        private const int MaximumKeyDataLength = 1024 * 1024;

        private static ReadOnlySpan<byte> DefaultInitialValue =>
            [0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6];

        /// <summary>
        /// Wraps key material using the selected key-wrap algorithm.
        /// </summary>
        /// <param name="algorithm">The wrapping algorithm to use.</param>
        /// <param name="keyEncryptionKey">The key encryption key, of 16, 24 or 32 bytes for AES.</param>
        /// <param name="keyData">The key material to wrap, whose length the algorithm constrains.</param>
        /// <returns>A new array holding the wrapped key material.</returns>
        public static byte[] Wrap(KeyWrapAlgorithm algorithm, ReadOnlySpan<byte> keyEncryptionKey, ReadOnlySpan<byte> keyData)
        {
            ValidateAlgorithm(algorithm);
            ValidateKeyEncryptionKey(keyEncryptionKey);

            if (algorithm == KeyWrapAlgorithm.AesKeyWrapWithPadding)
            {
                ValidatePaddedKeyData(keyData);
                return KeyWrapWithPadding.Wrap(keyEncryptionKey, keyData);
            }

            ValidateKeyData(keyData);

            var wrapped = new byte[keyData.Length + BlockSize];
            var state = new byte[16];
            var keyCopy = keyEncryptionKey.ToArray();

            try
            {
                DefaultInitialValue.CopyTo(wrapped);
                keyData.CopyTo(wrapped.AsSpan(BlockSize));

                using var aes = CreateAes(keyCopy);
                using var encryptor = aes.CreateEncryptor();
                var blockCount = keyData.Length / BlockSize;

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
        /// Attempts to unwrap RFC 3394 key material.
        /// </summary>
        /// <remarks>
        /// The returned key material belongs to the caller and should be cleared when no longer needed.
        /// On failure this method returns false and clears the returned key data.
        /// </remarks>
        /// <param name="algorithm">The wrapping algorithm the value was produced with.</param>
        /// <param name="keyEncryptionKey">The key encryption key, of 16, 24 or 32 bytes for AES.</param>
        /// <param name="wrappedKeyData">The wrapped form to unwrap.</param>
        /// <param name="keyData">Receives the unwrapped key material on success, and an empty array on failure.</param>
        /// <returns><see langword="true"/> when the wrapping was valid; <see langword="false"/> otherwise, which for AES wrapping means the key or the input was wrong.</returns>
        public static bool TryUnwrap(
            KeyWrapAlgorithm algorithm,
            ReadOnlySpan<byte> keyEncryptionKey,
            ReadOnlySpan<byte> wrappedKeyData,
            out byte[] keyData)
        {
            ValidateAlgorithm(algorithm);
            ValidateKeyEncryptionKey(keyEncryptionKey);

            if (algorithm == KeyWrapAlgorithm.AesKeyWrapWithPadding)
            {
                ValidatePaddedWrappedKeyData(wrappedKeyData);
                return KeyWrapWithPadding.TryUnwrap(keyEncryptionKey, wrappedKeyData, out keyData);
            }

            ValidateWrappedKeyData(wrappedKeyData);

            keyData = new byte[wrappedKeyData.Length - BlockSize];
            var initialValue = wrappedKeyData.Slice(0, BlockSize).ToArray();
            var state = new byte[16];
            var keyCopy = keyEncryptionKey.ToArray();

            try
            {
                wrappedKeyData.Slice(BlockSize).CopyTo(keyData);

                using var aes = CreateAes(keyCopy);
                using var decryptor = aes.CreateDecryptor();
                var blockCount = keyData.Length / BlockSize;

                for (var round = 5; round >= 0; round--)
                {
                    for (var block = blockCount; block >= 1; block--)
                    {
                        var offset = (block - 1) * BlockSize;
                        initialValue.CopyTo(state, 0);
                        keyData.AsSpan(offset, BlockSize).CopyTo(state.AsSpan(BlockSize));
                        var roundValue = BinaryPrimitives.ReadUInt64BigEndian(state)
                            ^ checked((ulong)((blockCount * round) + block));
                        BinaryPrimitives.WriteUInt64BigEndian(state, roundValue);
                        decryptor.TransformBlock(state, 0, state.Length, state, 0);

                        state.AsSpan(0, BlockSize).CopyTo(initialValue);
                        state.AsSpan(BlockSize, BlockSize).CopyTo(keyData.AsSpan(offset));
                    }
                }

                if (CryptographicOperations.FixedTimeEquals(initialValue, DefaultInitialValue))
                {
                    return true;
                }

                CryptographicOperations.ZeroMemory(keyData);
                keyData = [];
                return false;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(keyData);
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

        private static void ValidateAlgorithm(KeyWrapAlgorithm algorithm)
        {
            if (algorithm is not KeyWrapAlgorithm.AesKeyWrap and
                not KeyWrapAlgorithm.AesKeyWrapWithPadding)
            {
                throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
        }

        private static void ValidateKeyEncryptionKey(ReadOnlySpan<byte> keyEncryptionKey)
        {
            if (keyEncryptionKey.Length is not 16 and not 24 and not 32)
            {
                throw new ArgumentException(
                    "AES Key Wrap requires a 16-, 24-, or 32-byte key-encryption key.",
                    nameof(keyEncryptionKey));
            }
        }

        private static void ValidateKeyData(ReadOnlySpan<byte> keyData)
        {
            if (keyData.Length is < 16 or > MaximumKeyDataLength ||
                (keyData.Length % BlockSize) != 0)
            {
                throw new ArgumentException(
                    "RFC 3394 key data must be 16 bytes through 1 MiB and a multiple of 8 bytes.",
                    nameof(keyData));
            }
        }

        private static void ValidateWrappedKeyData(ReadOnlySpan<byte> wrappedKeyData)
        {
            if (wrappedKeyData.Length is < 24 or > MaximumKeyDataLength + BlockSize ||
                (wrappedKeyData.Length % BlockSize) != 0)
            {
                throw new ArgumentException(
                    "RFC 3394 wrapped key data must be 24 bytes through 1 MiB plus 8 bytes " +
                    "and a multiple of 8 bytes.",
                    nameof(wrappedKeyData));
            }
        }

        private static void ValidatePaddedKeyData(ReadOnlySpan<byte> keyData)
        {
            if (keyData.Length is < 1 or > MaximumKeyDataLength)
            {
                throw new ArgumentException("RFC 5649 key data must be between 1 byte and 1 MiB.", nameof(keyData));
            }
        }

        private static void ValidatePaddedWrappedKeyData(ReadOnlySpan<byte> wrappedKeyData)
        {
            if (wrappedKeyData.Length is < 16 or > MaximumKeyDataLength + BlockSize ||
                (wrappedKeyData.Length % BlockSize) != 0)
            {
                throw new ArgumentException(
                    "RFC 5649 wrapped key data must be 16 bytes through 1 MiB plus 8 bytes " +
                    "and a multiple of 8 bytes.",
                    nameof(wrappedKeyData));
            }
        }
    }
}
