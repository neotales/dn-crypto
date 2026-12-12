using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>Provides AES-SIV authenticated encryption from RFC 5297.</summary>
    public static class AesSiv
    {
        /// <summary>Gets the AES-SIV authentication tag size.</summary>
        public const int TagSizeInBytes = 16;

        /// <summary>Encrypts plaintext and prefixes the synthetic IV authentication tag.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt, or <see langword="default"/> for none.</param>
        /// <returns>A new array of the 16 byte synthetic IV tag followed by the ciphertext.</returns>
        public static byte[] Encrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> associatedData = default)
        {
            var output = new byte[TagSizeInBytes + plaintext.Length];
            Encrypt(key, plaintext, associatedData, output);
            return output;
        }

        /// <summary>Encrypts plaintext into a tag-prefixed output buffer.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt, or <see langword="default"/> for none.</param>
        /// <param name="output">A span of <c>plaintext.Length + 16</c> bytes. The first 16 receive the synthetic IV tag and the rest receive the ciphertext.</param>
        public static void Encrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<byte> associatedData,
            Span<byte> output)
        {
            if (output.Length != TagSizeInBytes + plaintext.Length)
                throw new ArgumentException("The output buffer has an invalid length.", nameof(output));

            SplitKey(key, out var macKey, out var encryptionKey);
            using var aes = CreateAes(macKey);
            S2V(aes, associatedData, plaintext, output[..TagSizeInBytes]);
            Crypt(output[..TagSizeInBytes], encryptionKey, plaintext, output[TagSizeInBytes..]);
        }

        /// <summary>Encrypts plaintext and prefixes the synthetic IV authentication tag.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt, split into the parts the caller supplies separately, in the order S2V hashes them.</param>
        /// <returns>A new array of the 16 byte synthetic IV tag followed by the ciphertext.</returns>
        public static byte[] Encrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<ReadOnlyMemory<byte>> associatedData)
        {
            var output = new byte[TagSizeInBytes + plaintext.Length];
            Encrypt(key, plaintext, associatedData, output);
            return output;
        }

        /// <summary>Encrypts plaintext into a tag-prefixed output buffer.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="plaintext">The plaintext to encrypt.</param>
        /// <param name="associatedData">Data to authenticate but not encrypt, split into the parts the caller supplies separately, in the order S2V hashes them.</param>
        /// <param name="output">A span of <c>plaintext.Length + 16</c> bytes. The first 16 receive the synthetic IV tag and the rest receive the ciphertext.</param>
        public static void Encrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> plaintext,
            ReadOnlySpan<ReadOnlyMemory<byte>> associatedData,
            Span<byte> output)
        {
            if (output.Length != TagSizeInBytes + plaintext.Length)
                throw new ArgumentException("The output buffer has an invalid length.", nameof(output));

            SplitKey(key, out var macKey, out var encryptionKey);
            using var aes = CreateAes(macKey);
            S2V(aes, associatedData, plaintext, output[..TagSizeInBytes]);
            Crypt(output[..TagSizeInBytes], encryptionKey, plaintext, output[TagSizeInBytes..]);
        }

        /// <summary>Authenticates and decrypts a tag-prefixed AES-SIV ciphertext.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="ciphertext">The ciphertext, with the 16 byte synthetic IV tag in front of it.</param>
        /// <param name="associatedData">The associated data given when encrypting. It must be identical to it.</param>
        /// <param name="plaintext">Receives the plaintext on success, and an empty array on failure.</param>
        /// <returns><see langword="true"/> when the tag verified; <see langword="false"/> otherwise.</returns>
        public static bool TryDecrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> associatedData,
            out byte[] plaintext)
        {
            plaintext = [];
            if (ciphertext.Length < TagSizeInBytes)
                return false;

            var output = new byte[ciphertext.Length - TagSizeInBytes];
            if (TryDecrypt(key, ciphertext, associatedData, output))
            {
                plaintext = output;
                return true;
            }

            CryptographicOperations.ZeroMemory(output);
            return false;
        }

        /// <summary>Authenticates and decrypts a tag-prefixed AES-SIV ciphertext.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="ciphertext">The ciphertext, with the 16 byte synthetic IV tag in front of it.</param>
        /// <param name="associatedData">The associated data given when encrypting. It must be identical to it.</param>
        /// <param name="plaintext">A span of <c>ciphertext.Length - 16</c> bytes to write the plaintext into.</param>
        /// <returns><see langword="true"/> when the tag verified; <see langword="false"/> otherwise.</returns>
        public static bool TryDecrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> associatedData,
            Span<byte> plaintext)
        {
            if (ciphertext.Length < TagSizeInBytes ||
                plaintext.Length != ciphertext.Length - TagSizeInBytes)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return false;
            }

            SplitKey(key, out var macKey, out var encryptionKey);
            var tag = ciphertext[..TagSizeInBytes];
            Crypt(tag, encryptionKey, ciphertext[TagSizeInBytes..], plaintext);

            Span<byte> expected = stackalloc byte[TagSizeInBytes];
            using var aes = CreateAes(macKey);
            S2V(aes, associatedData, plaintext, expected);
            if (CryptographicOperations.FixedTimeEquals(expected, tag))
                return true;

            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }

        /// <summary>Authenticates and decrypts a tag-prefixed AES-SIV ciphertext.</summary>
        /// <param name="key">The key encryption key, of 16, 24 or 32 bytes. A key of either half length encrypts deterministically and a key of 32 bytes is required for the randomised form.</param>
        /// <param name="ciphertext">The ciphertext, with the 16 byte synthetic IV tag in front of it.</param>
        /// <param name="associatedData">The associated data given when encrypting, split into the same parts. It must be identical to it.</param>
        /// <param name="plaintext">A span of <c>ciphertext.Length - 16</c> bytes to write the plaintext into.</param>
        /// <returns><see langword="true"/> when the tag verified; <see langword="false"/> otherwise.</returns>
        public static bool TryDecrypt(
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<ReadOnlyMemory<byte>> associatedData,
            Span<byte> plaintext)
        {
            if (ciphertext.Length < TagSizeInBytes ||
                plaintext.Length != ciphertext.Length - TagSizeInBytes)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                return false;
            }

            SplitKey(key, out var macKey, out var encryptionKey);
            var tag = ciphertext[..TagSizeInBytes];
            Crypt(tag, encryptionKey, ciphertext[TagSizeInBytes..], plaintext);

            Span<byte> expected = stackalloc byte[TagSizeInBytes];
            using var aes = CreateAes(macKey);
            S2V(aes, associatedData, plaintext, expected);
            if (CryptographicOperations.FixedTimeEquals(expected, tag))
                return true;

            CryptographicOperations.ZeroMemory(plaintext);
            return false;
        }

        private static void SplitKey(ReadOnlySpan<byte> key, out ReadOnlySpan<byte> macKey, out ReadOnlySpan<byte> encryptionKey)
        {
            if (key.Length is not (32 or 48 or 64))
                throw new ArgumentException("AES-SIV keys must be 32, 48, or 64 bytes.", nameof(key));

            var half = key.Length / 2;
            macKey = key[..half];
            encryptionKey = key[half..];
        }

        private static Aes CreateAes(ReadOnlySpan<byte> key)
        {
            var aes = Aes.Create();
            var keyBytes = key.ToArray();
            try
            {
                aes.Key = keyBytes;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }

            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            return aes;
        }

        private static void S2V(Aes aes, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext, Span<byte> tag)
        {
            Span<byte> d = stackalloc byte[TagSizeInBytes];
            Span<byte> block = stackalloc byte[TagSizeInBytes];
            Span<byte> zero = stackalloc byte[TagSizeInBytes];
            Cmac(aes, zero, d);
            Double(d);
            Cmac(aes, associatedData, block);
            Xor(d, block);
            FinishS2V(aes, plaintext, d, tag);
        }

        private static void S2V(
            Aes aes,
            ReadOnlySpan<ReadOnlyMemory<byte>> associatedData,
            ReadOnlySpan<byte> plaintext,
            Span<byte> tag)
        {
            Span<byte> d = stackalloc byte[TagSizeInBytes];
            Span<byte> block = stackalloc byte[TagSizeInBytes];
            Span<byte> zero = stackalloc byte[TagSizeInBytes];
            Cmac(aes, zero, d);
            for (var i = 0; i < associatedData.Length; i++)
            {
                Double(d);
                Cmac(aes, associatedData[i].Span, block);
                Xor(d, block);
            }

            FinishS2V(aes, plaintext, d, tag);
        }

        private static void FinishS2V(Aes aes, ReadOnlySpan<byte> plaintext, Span<byte> d, Span<byte> tag)
        {
            if (plaintext.Length >= TagSizeInBytes)
            {
                var rented = ArrayPool<byte>.Shared.Rent(plaintext.Length);
                var buffer = rented.AsSpan(0, plaintext.Length);
                try
                {
                    plaintext.CopyTo(buffer);
                    Xor(buffer[^TagSizeInBytes..], d);
                    Cmac(aes, buffer, tag);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buffer);
                    ArrayPool<byte>.Shared.Return(rented);
                }

                return;
            }

            Double(d);
            for (var i = 0; i < plaintext.Length; i++)
                d[i] ^= plaintext[i];
            d[plaintext.Length] ^= 0x80;
            Cmac(aes, d, tag);
        }

        private static void Cmac(Aes aes, ReadOnlySpan<byte> input, Span<byte> output)
        {
            Span<byte> l = stackalloc byte[TagSizeInBytes];
            Span<byte> k1 = stackalloc byte[TagSizeInBytes];
            Span<byte> last = stackalloc byte[TagSizeInBytes];
            Span<byte> encrypted = stackalloc byte[TagSizeInBytes];
            aes.EncryptEcb(l, encrypted, PaddingMode.None);
            encrypted.CopyTo(k1);
            Double(k1);
            if (input.Length > 0 && input.Length % TagSizeInBytes == 0)
            {
                input[^TagSizeInBytes..].CopyTo(last);
                Xor(last, k1);
            }
            else
            {
                Span<byte> k2 = stackalloc byte[TagSizeInBytes];
                k1.CopyTo(k2);
                Double(k2);
                var finalLength = input.Length % TagSizeInBytes;
                if (finalLength > 0)
                    input[^finalLength..].CopyTo(last);
                last[finalLength] ^= 0x80;
                Xor(last, k2);
            }

            Span<byte> state = stackalloc byte[TagSizeInBytes];
            var fullBlocks = input.Length / TagSizeInBytes;
            if (input.Length > 0 && input.Length % TagSizeInBytes == 0)
                fullBlocks--;

            for (var blockIndex = 0; blockIndex < fullBlocks; blockIndex++)
            {
                Xor(state, input.Slice(blockIndex * TagSizeInBytes, TagSizeInBytes));
                aes.EncryptEcb(state, encrypted, PaddingMode.None);
                encrypted.CopyTo(state);
            }

            Xor(state, last);
            aes.EncryptEcb(state, output, PaddingMode.None);
        }

        private static void Crypt(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (output.Length != input.Length)
                throw new ArgumentException("The output buffer has an invalid length.", nameof(output));

            Span<byte> counter = stackalloc byte[TagSizeInBytes];
            tag.CopyTo(counter);
            counter[8] &= 0x7F;
            counter[12] &= 0x7F;
            using var aes = CreateAes(key);
            Span<byte> stream = stackalloc byte[TagSizeInBytes];
            var offset = 0;
            while (offset < input.Length)
            {
                aes.EncryptEcb(counter, stream, PaddingMode.None);
                var length = Math.Min(TagSizeInBytes, input.Length - offset);
                for (var i = 0; i < length; i++)
                    output[offset + i] = (byte)(input[offset + i] ^ stream[i]);

                Increment(counter);
                offset += length;
            }
        }

        private static void Double(Span<byte> block)
        {
            var carry = 0;
            for (var i = block.Length - 1; i >= 0; i--)
            {
                var value = block[i];
                block[i] = (byte)((value << 1) | carry);
                carry = (value >> 7) & 1;
            }

            if (carry != 0)
                block[^1] ^= 0x87;
        }

        private static void Increment(Span<byte> counter)
        {
            var low = BinaryPrimitives.ReadUInt32BigEndian(counter[12..]);
            BinaryPrimitives.WriteUInt32BigEndian(counter[12..], low + 1);
            if (low != uint.MaxValue)
                return;

            var high = BinaryPrimitives.ReadUInt32BigEndian(counter[8..]);
            BinaryPrimitives.WriteUInt32BigEndian(counter[8..], high + 1);
        }

        private static void Xor(Span<byte> left, ReadOnlySpan<byte> right)
        {
            for (var i = 0; i < left.Length; i++)
                left[i] ^= right[i];
        }
    }
}
