namespace Neotales.Age
{

    /// <summary>
    /// The payload geometry and the chunk bookkeeping the age payload format fixes:
    /// 64 KiB chunks, a 16-byte file nonce, an 11-byte big-endian counter and one
    /// flag byte in the top bit of the last byte.
    /// </summary>
    internal static class AgeStreamCipher
    {
        /// <summary>The plaintext size of every chunk but the last.</summary>
        internal const int ChunkSize = 64 * 1024;

        /// <summary>The size of the file nonce that precedes the payload.</summary>
        internal const int NonceSize = 16;

        /// <summary>The size of the Poly1305 tag appended to every chunk.</summary>
        internal const int TagSize = 16;

        /// <summary>The size of a full encrypted chunk on the wire.</summary>
        internal const int EncryptedChunkSize = ChunkSize + TagSize;

        /// <summary>
        /// Builds the 12-byte chunk nonce: an 11-byte big-endian counter, then one
        /// byte whose top bit says whether this is the final chunk.
        /// </summary>
        /// <param name="counter">The chunk index.</param>
        /// <param name="isFinal">Whether the chunk is the last one.</param>
        /// <param name="nonce">The 12-byte buffer to fill.</param>
        internal static void BuildChunkNonce(ulong counter, bool isFinal, Span<byte> nonce)
        {
            for (var index = 10; index >= 0; index--)
            {
                nonce[index] = (byte)counter;
                counter >>= 8;
            }

            nonce[11] = isFinal ? (byte)1 : (byte)0;
        }

        /// <summary>
        /// Fills a buffer as far as the stream allows, which is how a chunk boundary is
        /// found: a short read means the final chunk.
        /// </summary>
        /// <param name="input">The stream to read.</param>
        /// <param name="buffer">The destination buffer.</param>
        /// <param name="count">The largest number of bytes to read.</param>
        /// <returns>The number of bytes read.</returns>
        internal static int ReadAtMost(Stream input, byte[] buffer, int count)
        {
            var offset = 0;
            while (offset < count)
            {
                var read = input.Read(buffer, offset, count - offset);
                if (read == 0)
                {
                    break;
                }

                offset += read;
            }

            return offset;
        }

        /// <summary>
        /// Fills a buffer completely or refuses a truncated file.
        /// </summary>
        /// <param name="input">The stream to read.</param>
        /// <param name="buffer">The destination buffer.</param>
        /// <param name="count">The number of bytes required.</param>
        /// <exception cref="AgeException">The stream ended early.</exception>
        internal static void ReadExactly(Stream input, byte[] buffer, int count)
        {
            if (ReadAtMost(input, buffer, count) != count)
            {
                throw new AgeException("The age file is truncated.");
            }
        }

        /// <summary>
        /// Works out how many chunks a payload of a known encrypted size holds, and
        /// refuses any size that the chunk geometry cannot produce.
        /// </summary>
        /// <param name="encryptedSize">The payload size in bytes, tags included.</param>
        /// <returns>The chunk count and the plaintext size.</returns>
        /// <exception cref="AgeException">The size is not one the format can produce.</exception>
        internal static StreamLayout GetLayout(long encryptedSize)
        {
            if (encryptedSize < TagSize)
            {
                throw new AgeException("The age payload is truncated.");
            }

            if (encryptedSize > long.MaxValue - EncryptedChunkSize + 1)
            {
                throw new AgeException("The age payload is too large.");
            }

            var chunks = (encryptedSize + EncryptedChunkSize - 1) /
                EncryptedChunkSize;
            var plaintextSize = encryptedSize - (chunks * TagSize);
            var expectedChunks = plaintextSize == 0
                ? 1
                : (plaintextSize + ChunkSize - 1) / ChunkSize;
            if (expectedChunks != chunks)
            {
                throw new AgeException("The age payload has an invalid size.");
            }

            return new StreamLayout(chunks, plaintextSize);
        }

        /// <summary>
        /// The shape of a payload whose total size is already known.
        /// </summary>
        /// <param name="Chunks">The number of chunks, the last one included.</param>
        /// <param name="PlaintextSize">The total plaintext size in bytes.</param>
        internal readonly record struct StreamLayout(long Chunks, long PlaintextSize);
    }
}
