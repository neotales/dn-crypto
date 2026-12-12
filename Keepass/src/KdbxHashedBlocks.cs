using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// KDBX 3 hashed payload blocks (SHA-256 per block, no HMAC).
    /// </summary>
    /// <remarks>
    /// KDBX 3 frames the payload into blocks of at most 1 MiB, each preceded by its
    /// index, its SHA-256 and its length, and terminated by an empty block whose hash
    /// is all zeroes. The hash is an integrity check, not a keyed one: a KDBX 3 file
    /// whose hash is tampered with is detected, and a KDBX 3 file whose *contents*
    /// are tampered with is not, which is why KDBX 4 replaced this with an HMAC.
    /// </remarks>
    public static class KdbxHashedBlocks
    {
        /// <summary>
        /// Wraps a stream so that reading it yields the payload of a KDBX 3
        /// block-framed file.
        /// </summary>
        /// <param name="source">The decrypted KDBX 3 payload.</param>
        /// <param name="options">The limit each block's declared length is checked against.</param>
        /// <returns>
        /// A read-only stream over the block contents. Disposing it clears the block
        /// currently held.
        /// </returns>
        public static Stream CreateReadStream(Stream source, KdbxReadOptions options)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            return new KdbxHashedBlockReadStream(source, options);
        }

        /// <summary>
        /// Writes a stream out in KDBX 3 hashed blocks.
        /// </summary>
        /// <param name="destination">Where the framed blocks are written.</param>
        /// <param name="source">The bytes to frame.</param>
        /// <param name="blockSize">The block size, at least 1.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="blockSize"/> is less than 1.</exception>
        /// <returns>A task that completes when the framed blocks have been written.</returns>
        public static async Task WriteAsync(
            Stream destination,
            Stream source,
            int blockSize,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(source);
            ArgumentOutOfRangeException.ThrowIfLessThan(blockSize, 1);

            var buffer = ArrayPool<byte>.Shared.Rent(blockSize);
            try
            {
                uint index = 0;
                while (true)
                {
                    var count = await ReadUpToAsync(source, buffer.AsMemory(0, blockSize), cancellationToken);
                    await WriteBlockAsync(destination, index, buffer.AsMemory(0, count), cancellationToken);
                    if (count == 0)
                    {
                        return;
                    }

                    index++;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        /// <summary>
        /// Writes one KDBX 3 block: the 40-byte header, then the block, unless it is
        /// the empty terminal block.
        /// </summary>
        /// <param name="destination">Where the block is written.</param>
        /// <param name="index">The zero-based block index.</param>
        /// <param name="block">The block contents; empty for the terminal block.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the block has been written.</returns>
        internal static async Task WriteBlockAsync(
            Stream destination,
            uint index,
            ReadOnlyMemory<byte> block,
            CancellationToken cancellationToken)
        {
            var header = new byte[40];
            BinaryPrimitives.WriteUInt32LittleEndian(header, index);
            var hash = block.IsEmpty ? new byte[32] : SHA256.HashData(block.Span);
            hash.CopyTo(header.AsSpan(4));
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(36), block.Length);
            try
            {
                await destination.WriteAsync(header, cancellationToken);
                if (!block.IsEmpty)
                {
                    await destination.WriteAsync(block, cancellationToken);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
                CryptographicOperations.ZeroMemory(header);
            }
        }

        private static async Task<int> ReadUpToAsync(Stream source, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var read = await source.ReadAsync(buffer[offset..], cancellationToken);
                if (read == 0)
                {
                    break;
                }

                offset += read;
            }

            return offset;
        }

        /// <summary>
        /// Presents the block contents of a KDBX 3 payload as a plain read-only
        /// stream.
        /// </summary>
        private sealed class KdbxHashedBlockReadStream : Stream
        {
            private readonly Stream source;
            private readonly KdbxReadOptions options;
            private byte[] current = [];
            private int offset;
            private uint expectedIndex;
            private bool ended;

            /// <summary>
            /// Initializes a new instance of the <see cref="KdbxHashedBlockReadStream"/> class.
            /// </summary>
            /// <param name="source">The decrypted payload.</param>
            /// <param name="options">The limit each block's declared length is checked against.</param>
            public KdbxHashedBlockReadStream(Stream source, KdbxReadOptions options)
            {
                this.source = source;
                this.options = options;
            }

            /// <inheritdoc/>
            public override bool CanRead => true;

            /// <inheritdoc/>
            public override bool CanSeek => false;

            /// <inheritdoc/>
            public override bool CanWrite => false;

            /// <inheritdoc/>
            public override long Length => throw new NotSupportedException();

            /// <inheritdoc/>
            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override int Read(byte[] buffer, int offset, int count)
            {
                return this.ReadAsync(buffer.AsMemory(offset, count))
                    .AsTask()
                    .GetAwaiter()
                    .GetResult();
            }

            /// <inheritdoc/>
            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (this.ended)
                {
                    return 0;
                }

                if (this.offset >= this.current.Length)
                {
                    if (!await this.ReadNextBlockAsync(cancellationToken))
                    {
                        return 0;
                    }
                }

                var n = Math.Min(buffer.Length, this.current.Length - this.offset);
                this.current.AsSpan(this.offset, n).CopyTo(buffer.Span);
                this.offset += n;
                return n;
            }

            /// <inheritdoc/>
            public override void Flush()
            {
            }

            /// <inheritdoc/>
            public override long Seek(long offset, SeekOrigin origin)
                => throw new NotSupportedException();

            /// <inheritdoc/>
            public override void SetLength(long value)
                => throw new NotSupportedException();

            /// <inheritdoc/>
            public override void Write(byte[] buffer, int offset, int count)
                => throw new NotSupportedException();

            /// <inheritdoc/>
            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    CryptographicOperations.ZeroMemory(this.current);
                }

                base.Dispose(disposing);
            }

            private async Task<bool> ReadNextBlockAsync(CancellationToken cancellationToken)
            {
                var header = new byte[40];
                await ReadExactAsync(this.source, header, cancellationToken);
                var index = BinaryPrimitives.ReadUInt32LittleEndian(header);
                var hash = header.AsMemory(4, 32);
                var length = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(36));
                if (index != this.expectedIndex)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX hashed block index.");
                }

                if (length < 0 || length > this.options.MaxBlockBytes)
                {
                    throw new KdbxFormatException(
                        KdbxFailureKind.ResourceLimit,
                        "The KDBX hashed block exceeds the configured limit.");
                }

                if (length == 0)
                {
                    if (hash.Span.ContainsAnyExcept((byte)0))
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX hashed terminal block is invalid.");
                    }

                    this.ended = true;
                    return false;
                }

                if (this.expectedIndex >= this.options.MaxBlocks)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The hashed block count exceeds the configured limit.");
                var block = new byte[length];
                await ReadExactAsync(this.source, block, cancellationToken);
                var actual = SHA256.HashData(block);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(actual, hash.Span))
                    {
                        throw new CryptographicException(
                            "KDBX hashed block checksum validation failed.");
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(actual);
                }

                CryptographicOperations.ZeroMemory(this.current);
                this.current = block;
                this.offset = 0;
                this.expectedIndex++;
                return true;
            }
        }

        private static async Task ReadExactAsync(Stream source, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var read = await source.ReadAsync(buffer[offset..], cancellationToken);
                if (read == 0)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX hashed block stream is truncated.");
                }

                offset += read;
            }
        }
    }
}
