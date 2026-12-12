using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// KDBX 4 HMAC-framed payload blocks.
    /// </summary>
    /// <remarks>
    /// This is the construct that replaced KDBX 3's plain SHA-256 block hashes. Each
    /// block is preceded by a 32-byte HMAC-SHA256 tag and a four-byte little-endian
    /// length, and the tag covers the block index, the length and the block, keyed by
    /// a per-block key derived from the base key. A block that is reordered, resized
    /// or altered is detected, and the empty terminal block ends the stream: nothing
    /// may follow it.
    /// <para>
    /// The tag is checked before the block is handed to the caller, so a caller never
    /// sees a block this library has not verified. The derived per-block keys and the
    /// tags themselves are cleared before the method returns, on the failure paths
    /// as well as the successful one.
    /// </para>
    /// </remarks>
    public static class KdbxHmacBlocks
    {
        /// <summary>
        /// Writes a stream out in HMAC-framed blocks, with a terminal empty block.
        /// </summary>
        /// <param name="destination">Where the framed blocks are written.</param>
        /// <param name="source">The bytes to frame.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="blockSize">The block size, at least 1.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <exception cref="ArgumentException">
        /// <paramref name="destination"/> is not writable or <paramref name="source"/>
        /// is not readable.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="blockSize"/> is less than 1.</exception>
        /// <returns>A task that completes when the framed blocks have been written.</returns>
        public static async Task WriteAsync(
            Stream destination,
            Stream source,
            ReadOnlyMemory<byte> baseKey,
            int blockSize,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(source);
            if (!destination.CanWrite)
            {
                throw new ArgumentException("The destination stream is not writable.", nameof(destination));
            }

            if (!source.CanRead)
            {
                throw new ArgumentException("The source stream is not readable.", nameof(source));
            }

            ArgumentOutOfRangeException.ThrowIfLessThan(blockSize, 1);

            var buffer = ArrayPool<byte>.Shared.Rent(blockSize);
            try
            {
                ulong index = 0;
                while (true)
                {
                    var count = await ReadBlockAsync(source, buffer.AsMemory(0, blockSize), cancellationToken);
                    if (count == 0)
                    {
                        await WriteBlockAsync(destination, index, ReadOnlyMemory<byte>.Empty, baseKey, cancellationToken);
                        return;
                    }

                    await WriteBlockAsync(destination, index++, buffer.AsMemory(0, count), baseKey, cancellationToken);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        /// <summary>
        /// Reads HMAC-framed blocks, verifying each tag before writing the block out.
        /// </summary>
        /// <param name="source">The framed blocks.</param>
        /// <param name="destination">Where the verified block contents are written.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="options">The limit each block's declared length is checked against.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <exception cref="ArgumentException">
        /// <paramref name="source"/> is not readable or <paramref name="destination"/>
        /// is not writable.
        /// </exception>
        /// <exception cref="KdbxFormatException">
        /// A declared length is over <see cref="KdbxReadOptions.MaxBlockBytes"/>, a
        /// block is truncated, or data follows the terminal block.
        /// </exception>
        /// <exception cref="CryptographicException">A block's tag does not verify.</exception>
        /// <returns>A task that completes when the verified blocks have been written out.</returns>
        public static async Task ReadAsync(
            Stream source,
            Stream destination,
            ReadOnlyMemory<byte> baseKey,
            KdbxReadOptions options,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(options);
            if (!source.CanRead)
            {
                throw new ArgumentException("The source stream is not readable.", nameof(source));
            }

            if (!destination.CanWrite)
            {
                throw new ArgumentException("The destination stream is not writable.", nameof(destination));
            }

            options.Validate();
            var prefix = ArrayPool<byte>.Shared.Rent(36);
            var block = ArrayPool<byte>.Shared.Rent(options.MaxBlockBytes);
            try
            {
                ulong index = 0;
                while (true)
                {
                    await ReadExactlyAsync(source, prefix.AsMemory(0, 36), cancellationToken);
                    var length = BinaryPrimitives.ReadUInt32LittleEndian(prefix.AsSpan(32));
                    if (length > options.MaxBlockBytes)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block exceeds the configured limit.");
                    }

                    if (length != 0 && index >= (ulong)options.MaxBlocks)
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block count exceeds the configured limit.");
                    await ReadExactlyAsync(source, block.AsMemory(0, (int)length), cancellationToken);
                    var expected = CalculateTag(index, length, block.AsSpan(0, (int)length), baseKey.Span);
                    var isValid = CryptographicOperations.FixedTimeEquals(prefix.AsSpan(0, 32), expected);
                    CryptographicOperations.ZeroMemory(expected);
                    if (!isValid)
                    {
                        throw new CryptographicException("KDBX payload HMAC validation failed.");
                    }

                    if (length == 0)
                    {
                        if (await source.ReadAsync(prefix.AsMemory(0, 1), cancellationToken) != 0)
                        {
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Trailing HMAC block data.");
                        }

                        return;
                    }

                    await destination.WriteAsync(block.AsMemory(0, (int)length), cancellationToken);
                    index++;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(prefix);
                CryptographicOperations.ZeroMemory(block);
                ArrayPool<byte>.Shared.Return(prefix);
                ArrayPool<byte>.Shared.Return(block);
            }
        }

        /// <summary>
        /// Frames a buffer in memory.
        /// </summary>
        /// <param name="input">The bytes to frame.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="blockSize">The block size, at least 1.</param>
        /// <returns>The framed bytes, terminal empty block included.</returns>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="blockSize"/> is less than 1.</exception>
        public static byte[] Write(ReadOnlySpan<byte> input, ReadOnlySpan<byte> baseKey, int blockSize)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(blockSize, 1);

            using var output = new MemoryStream();
            ulong index = 0;
            for (var offset = 0; offset < input.Length; index++)
            {
                var length = Math.Min(blockSize, input.Length - offset);
                WriteBlock(output, index, input.Slice(offset, length), baseKey);
                offset += length;
            }

            WriteBlock(output, index, [], baseKey);
            return output.ToArray();
        }

        /// <summary>
        /// Verifies and unframes a buffer.
        /// </summary>
        /// <param name="input">The framed bytes, terminal empty block included.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="options">The limit each block's declared length is checked against.</param>
        /// <returns>The concatenated block contents.</returns>
        /// <exception cref="KdbxFormatException">
        /// A declared length is over <see cref="KdbxReadOptions.MaxBlockBytes"/>, a
        /// block is truncated or claims more bytes than remain, or data follows the
        /// terminal block.
        /// </exception>
        /// <exception cref="CryptographicException">A block's tag does not verify.</exception>
        public static byte[] Read(ReadOnlySpan<byte> input, ReadOnlySpan<byte> baseKey, KdbxReadOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            using var output = new MemoryStream();
            var offset = 0;
            ulong index = 0;
            while (true)
            {
                if (offset > input.Length - 36)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated HMAC block.");
                }

                var tag = input.Slice(offset, 32);
                var length = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(offset + 32, 4));
                offset += 36;
                if (length > options.MaxBlockBytes)
                {
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block exceeds the configured limit.");
                }

                if (length != 0 && index >= (ulong)options.MaxBlocks)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block count exceeds the configured limit.");
                if (offset > input.Length - length)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid HMAC block length.");
                }

                var block = input.Slice(offset, (int)length);
                offset += (int)length;
                var expected = CalculateTag(index, length, block, baseKey);
                var isValid = CryptographicOperations.FixedTimeEquals(tag, expected);
                CryptographicOperations.ZeroMemory(expected);
                if (!isValid)
                {
                    throw new CryptographicException("KDBX payload HMAC validation failed.");
                }

                if (length == 0)
                {
                    if (offset != input.Length)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Trailing HMAC block data.");
                    }

                    return output.ToArray();
                }

                output.Write(block);
                index++;
            }
        }

        /// <summary>
        /// Creates a stream that frames everything written to it.
        /// </summary>
        /// <param name="destination">Where the framed blocks are written.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="blockSize">The block size, at least 1.</param>
        /// <returns>
        /// The write stream. <see cref="KdbxHmacBlockWriteStream.CompleteAsync"/> must
        /// be called to write the terminal block; disposing alone does not.
        /// </returns>
        internal static KdbxHmacBlockWriteStream CreateWriteStream(Stream destination, ReadOnlyMemory<byte> baseKey, int blockSize)
        {
            return new KdbxHmacBlockWriteStream(destination, baseKey, blockSize);
        }

        /// <summary>
        /// Creates a stream that verifies and unframes a framed payload as it is read.
        /// </summary>
        /// <param name="source">The framed blocks.</param>
        /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
        /// <param name="options">The limit each block's declared length is checked against.</param>
        /// <returns>The read stream.</returns>
        internal static KdbxHmacBlockReadStream CreateReadStream(Stream source, ReadOnlyMemory<byte> baseKey, KdbxReadOptions options)
        {
            return new KdbxHmacBlockReadStream(source, baseKey, options);
        }

        private static void WriteBlock(Stream output, ulong index, ReadOnlySpan<byte> block, ReadOnlySpan<byte> baseKey)
        {
            var length = checked((uint)block.Length);
            var tag = CalculateTag(index, length, block, baseKey);
            try
            {
                output.Write(tag);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(tag);
            }

            Span<byte> lengthBytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(lengthBytes, length);
            output.Write(lengthBytes);
            output.Write(block);
        }

        private static async Task WriteBlockAsync(
            Stream output,
            ulong index,
            ReadOnlyMemory<byte> block,
            ReadOnlyMemory<byte> baseKey,
            CancellationToken cancellationToken)
        {
            var length = checked((uint)block.Length);
            var tag = CalculateTag(index, length, block.Span, baseKey.Span);
            try
            {
                await output.WriteAsync(tag, cancellationToken);
                var lengthBytes = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(lengthBytes, length);
                try
                {
                    await output.WriteAsync(lengthBytes, cancellationToken);
                    await output.WriteAsync(block, cancellationToken);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(lengthBytes);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(tag);
            }
        }

        private static byte[] CalculateTag(ulong index, uint length, ReadOnlySpan<byte> block, ReadOnlySpan<byte> baseKey)
        {
            var keyMaterial = new byte[sizeof(ulong) + baseKey.Length];
            KdbxMemoryTestHooks.TrackSensitiveBuffer(keyMaterial);
            BinaryPrimitives.WriteUInt64LittleEndian(keyMaterial, index);
            baseKey.CopyTo(keyMaterial.AsSpan(sizeof(ulong)));
            byte[]? key = null;
            try
            {
                key = SHA512.HashData(keyMaterial);
                Span<byte> prefix = stackalloc byte[12];
                BinaryPrimitives.WriteUInt64LittleEndian(prefix, index);
                BinaryPrimitives.WriteUInt32LittleEndian(prefix[8..], length);
                using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
                hmac.AppendData(prefix);
                hmac.AppendData(block);
                var tag = hmac.GetHashAndReset();
                KdbxMemoryTestHooks.TrackSensitiveBuffer(tag);
                return tag;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyMaterial);
                if (key is not null)
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }

        private static async Task<int> ReadBlockAsync(Stream source, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var count = await source.ReadAsync(buffer[offset..], cancellationToken);
                if (count == 0)
                {
                    break;
                }

                offset += count;
            }

            return offset;
        }

        private static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var count = await stream.ReadAsync(buffer[offset..], cancellationToken);
                if (count == 0)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated HMAC block.");
                }

                offset += count;
            }
        }

        /// <summary>
        /// Frames everything written to it into HMAC-framed blocks.
        /// </summary>
        /// <remarks>
        /// A full block is framed as soon as it fills, so a caller writing a large
        /// payload never holds more than one block in memory. The terminal block is
        /// written by <see cref="CompleteAsync"/>, which is deliberately not implicit
        /// in disposal: a file that ends without it is truncated, and a reader should
        /// see that rather than have it papered over.
        /// </remarks>
        internal sealed class KdbxHmacBlockWriteStream : Stream
        {
            private readonly Stream destination;
            private readonly ReadOnlyMemory<byte> baseKey;
            private readonly byte[] block;
            private readonly int blockSize;
            private int count;
            private ulong index;
            private bool completed;
            private bool disposed;

            /// <summary>
            /// Initializes a new instance of the <see cref="KdbxHmacBlockWriteStream"/> class.
            /// </summary>
            /// <param name="destination">Where the framed blocks are written.</param>
            /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
            /// <param name="blockSize">The block size, at least 1.</param>
            /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
            /// <exception cref="ArgumentOutOfRangeException"><paramref name="blockSize"/> is less than 1.</exception>
            public KdbxHmacBlockWriteStream(Stream destination, ReadOnlyMemory<byte> baseKey, int blockSize)
            {
                ArgumentNullException.ThrowIfNull(destination);
                if (!destination.CanWrite)
                {
                    throw new ArgumentException("The destination stream is not writable.", nameof(destination));
                }

                ArgumentOutOfRangeException.ThrowIfLessThan(blockSize, 1);

                this.destination = destination;
                this.baseKey = baseKey;
                this.blockSize = blockSize;
                this.block = ArrayPool<byte>.Shared.Rent(blockSize);
            }

            /// <inheritdoc/>
            public override bool CanRead => false;

            /// <inheritdoc/>
            public override bool CanSeek => false;

            /// <inheritdoc/>
            public override bool CanWrite => !this.disposed;

            /// <inheritdoc/>
            public override long Length => throw new NotSupportedException();

            /// <inheritdoc/>
            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override void Flush()
            {
            }

            /// <inheritdoc/>
            public override Task FlushAsync(CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Task.CompletedTask;
            }

            /// <inheritdoc/>
            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            [System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.CodeQuality", "CA2012", Justification = "GetAwaiter consumes the returned ValueTask exactly once.")]
            public override void Write(byte[] buffer, int offset, int count)
            {
                this.WriteAsync(buffer.AsMemory(offset, count)).GetAwaiter().GetResult();
            }

            /// <inheritdoc/>
            public override void Write(ReadOnlySpan<byte> buffer)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                if (this.completed)
                {
                    throw new InvalidOperationException("The HMAC block stream has completed.");
                }

                while (!buffer.IsEmpty)
                {
                    var copied = Math.Min(this.blockSize - this.count, buffer.Length);
                    buffer[..copied].CopyTo(this.block.AsSpan(this.count));
                    this.count += copied;
                    buffer = buffer[copied..];
                    if (this.count == this.blockSize)
                    {
                        WriteBlockAsync(
                            this.destination,
                            this.index++,
                            this.block.AsMemory(0, this.count),
                            this.baseKey,
                            CancellationToken.None).GetAwaiter().GetResult();
                        CryptographicOperations.ZeroMemory(this.block);
                        this.count = 0;
                    }
                }
            }

            /// <inheritdoc/>
            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                return this.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            }

            /// <inheritdoc/>
            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                if (this.completed)
                {
                    throw new InvalidOperationException("The HMAC block stream has completed.");
                }

                while (!buffer.IsEmpty)
                {
                    var copied = Math.Min(this.blockSize - this.count, buffer.Length);
                    buffer[..copied].CopyTo(this.block.AsMemory(this.count));
                    this.count += copied;
                    buffer = buffer[copied..];
                    if (this.count == this.blockSize)
                    {
                        await WriteBlockAsync(
                            this.destination,
                            this.index++,
                            this.block.AsMemory(0, this.count),
                            this.baseKey,
                            cancellationToken);
                        CryptographicOperations.ZeroMemory(this.block);
                        this.count = 0;
                    }
                }
            }

            /// <summary>
            /// Writes any partial block and then the terminal empty block. Calling it
            /// twice is harmless.
            /// </summary>
            /// <param name="cancellationToken">Cancels the write.</param>
            /// <exception cref="ObjectDisposedException">This stream has been disposed.</exception>
            /// <returns>A task that completes when the terminal block has been written.</returns>
            public async Task CompleteAsync(CancellationToken cancellationToken)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                if (this.completed)
                {
                    return;
                }

                if (this.count > 0)
                {
                    await WriteBlockAsync(
                        this.destination,
                        this.index++,
                        this.block.AsMemory(0, this.count),
                        this.baseKey,
                        cancellationToken);
                    CryptographicOperations.ZeroMemory(this.block);
                    this.count = 0;
                }

                await WriteBlockAsync(
                    this.destination,
                    this.index,
                    ReadOnlyMemory<byte>.Empty,
                    this.baseKey,
                    cancellationToken);
                this.completed = true;
            }

            /// <inheritdoc/>
            protected override void Dispose(bool disposing)
            {
                if (disposing && !this.disposed)
                {
                    CryptographicOperations.ZeroMemory(this.block);
                    ArrayPool<byte>.Shared.Return(this.block);
                    this.disposed = true;
                }

                base.Dispose(disposing);
            }
        }

        /// <summary>
        /// Verifies and unframes HMAC-framed blocks as they are read.
        /// </summary>
        /// <remarks>
        /// A block's tag is verified before any of its bytes reach the caller, so a
        /// caller never sees a block this library has not checked. The per-block keys
        /// and the block buffer are cleared on disposal.
        /// </remarks>
        internal sealed class KdbxHmacBlockReadStream : Stream
        {
            private readonly Stream source;
            private readonly byte[] baseKey;
            private readonly KdbxReadOptions options;
            private readonly byte[] prefix = new byte[36];
            private byte[]? block;
            private int offset;
            private int count;
            private ulong index;
            private bool completed;
            private bool disposed;

            /// <summary>
            /// Initializes a new instance of the <see cref="KdbxHmacBlockReadStream"/> class.
            /// </summary>
            /// <param name="source">The framed blocks.</param>
            /// <param name="baseKey">The 64-byte base key the per-block keys are derived from.</param>
            /// <param name="options">The limit each block's declared length is checked against.</param>
            /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
            public KdbxHmacBlockReadStream(Stream source, ReadOnlyMemory<byte> baseKey, KdbxReadOptions options)
            {
                ArgumentNullException.ThrowIfNull(source);
                ArgumentNullException.ThrowIfNull(options);
                if (!source.CanRead)
                {
                    throw new ArgumentException("The source stream is not readable.", nameof(source));
                }

                options.Validate();
                this.source = source;
                this.baseKey = baseKey.ToArray();
                this.options = options;
            }

            /// <inheritdoc/>
            public override bool CanRead => !this.disposed;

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
            public override void Flush()
            {
            }

            /// <inheritdoc/>
            [System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.CodeQuality", "CA2012", Justification = "GetAwaiter consumes the returned ValueTask exactly once.")]
            public override int Read(byte[] buffer, int offset, int count)
            {
                return this.ReadAsync(buffer.AsMemory(offset, count)).GetAwaiter().GetResult();
            }

            /// <inheritdoc/>
            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            /// <inheritdoc/>
            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                if (buffer.IsEmpty || this.completed)
                {
                    return 0;
                }

                while (this.offset == this.count)
                {
                    if (!await this.ReadBlockAsync(cancellationToken))
                    {
                        return 0;
                    }
                }

                var copied = Math.Min(buffer.Length, this.count - this.offset);
                this.block!.AsMemory(this.offset, copied).CopyTo(buffer);
                this.offset += copied;
                return copied;
            }

            /// <inheritdoc/>
            protected override void Dispose(bool disposing)
            {
                if (disposing && !this.disposed)
                {
                    CryptographicOperations.ZeroMemory(this.baseKey);
                    CryptographicOperations.ZeroMemory(this.prefix);
                    if (this.block is not null)
                    {
                        CryptographicOperations.ZeroMemory(this.block);
                        ArrayPool<byte>.Shared.Return(this.block);
                    }

                    this.disposed = true;
                }

                base.Dispose(disposing);
            }

            private async Task<bool> ReadBlockAsync(CancellationToken cancellationToken)
            {
                await KdbxHmacBlocks.ReadExactlyAsync(this.source, this.prefix, cancellationToken);
                var length = BinaryPrimitives.ReadUInt32LittleEndian(this.prefix.AsSpan(32));
                if (length > this.options.MaxBlockBytes)
                {
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block exceeds the configured limit.");
                }

                if (length != 0 && this.index >= (ulong)this.options.MaxBlocks)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The HMAC block count exceeds the configured limit.");
                if (this.block is null)
                {
                    this.block = ArrayPool<byte>.Shared.Rent(this.options.MaxBlockBytes);
                }

                await KdbxHmacBlocks.ReadExactlyAsync(this.source, this.block.AsMemory(0, checked((int)length)), cancellationToken);
                var expected = CalculateTag(this.index, length, this.block.AsSpan(0, checked((int)length)), this.baseKey);
                var isValid = CryptographicOperations.FixedTimeEquals(this.prefix.AsSpan(0, 32), expected);
                CryptographicOperations.ZeroMemory(expected);
                if (!isValid)
                {
                    throw new CryptographicException("KDBX payload HMAC validation failed.");
                }

                if (length == 0)
                {
                    if (await this.source.ReadAsync(this.prefix.AsMemory(0, 1), cancellationToken) != 0)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Trailing HMAC block data.");
                    }

                    this.completed = true;
                    return false;
                }

                this.offset = 0;
                this.count = checked((int)length);
                this.index++;
                return true;
            }
        }
    }
}
