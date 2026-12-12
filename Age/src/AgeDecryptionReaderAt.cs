using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// Provides authenticated random access to an age v1 plaintext payload.
    /// </summary>
    /// <remarks>
    /// The final ciphertext chunk is authenticated when the reader is created. The
    /// reader keeps at most one decrypted chunk cached, so its memory use does not
    /// grow with the plaintext size.
    /// <example>
    /// <code lang="csharp">
    /// var reader = AgeFile.DecryptReaderAt(input, encrypted.Length, identities);
    /// var archive = new ZipArchive(reader, ZipArchiveMode.Read);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeDecryptionReaderAt : Stream
    {
        private readonly Stream source;
        private readonly long payloadOffset;
        private readonly long payloadSize;
        private readonly long plaintextSize;
        private readonly long chunks;
        private readonly byte[] payloadKey;
        private readonly byte[] encrypted = new byte[AgeStreamCipher.EncryptedChunkSize];
        private readonly byte[] chunkNonce = new byte[12];
        private readonly byte[] cache = new byte[AgeStreamCipher.ChunkSize];
        private readonly Lock sync = new();
        private long cachedChunk = -1;
        private int cachedLength;
        private long position;
        private bool disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeDecryptionReaderAt"/> class and
        /// checks that the payload size is one the chunk geometry can produce.
        /// </summary>
        /// <param name="source">The binary age file.</param>
        /// <param name="payloadOffset">The offset of the payload in <paramref name="source"/>.</param>
        /// <param name="payloadSize">The payload size in bytes, tags included.</param>
        /// <param name="fileKey">The 16-byte file key recovered from the header.</param>
        /// <param name="options">The bounds applied while reading the payload.</param>
        /// <exception cref="AgeException">The payload size is not one the format can produce.</exception>
        internal AgeDecryptionReaderAt(
            Stream source,
            long payloadOffset,
            long payloadSize,
            byte[] fileKey,
            AgeReadOptions options)
        {
            this.source = source;
            this.payloadOffset = payloadOffset;
            this.payloadSize = payloadSize;
            AgeStreamCipher.StreamLayout layout;
            try
            {
                layout = AgeStreamCipher.GetLayout(payloadSize);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(fileKey);
                throw;
            }

            this.chunks = layout.Chunks;
            this.plaintextSize = layout.PlaintextSize;
            if (this.plaintextSize > options.MaxPayloadBytes)
            {
                CryptographicOperations.ZeroMemory(fileKey);
                throw new AgeException("The age payload exceeds the configured limit.");
            }

            byte[]? nonce = null;
            try
            {
                nonce = ReadNonce(
                    source,
                    payloadOffset - AgeStreamCipher.NonceSize);
                this.payloadKey = CryptoPrimitives.Hkdf(fileKey, nonce, "payload");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fileKey);
                if (nonce is not null)
                {
                    CryptographicOperations.ZeroMemory(nonce);
                }
            }

            try
            {
                this.DecryptChunk(this.chunks - 1);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(this.payloadKey);
                throw;
            }
        }

        /// <summary>
        /// Gets the decrypted stream represented by this random-access reader.
        /// </summary>
        public AgeDecryptionReaderAt Reader => this;

        /// <summary>
        /// Gets the plaintext size in bytes.
        /// </summary>
        public long PlaintextSize => this.plaintextSize;

        /// <inheritdoc />
        public override bool CanRead => !this.disposed;

        /// <inheritdoc />
        public override bool CanSeek => !this.disposed;

        /// <inheritdoc />
        public override bool CanWrite => false;

        /// <inheritdoc />
        public override long Length => this.plaintextSize;

        /// <inheritdoc />
        public override long Position
        {
            get => this.position;
            set
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                if (value < 0 || value > this.plaintextSize)
                {
                    throw new ArgumentOutOfRangeException(nameof(value));
                }

                this.position = value;
            }
        }

        /// <summary>
        /// Deconstructs the reader and its plaintext length.
        /// </summary>
        /// <param name="reader">The decrypted random-access reader.</param>
        /// <param name="length">The plaintext length.</param>
        public void Deconstruct(out Stream reader, out long length)
        {
            reader = this;
            length = this.plaintextSize;
        }

        /// <inheritdoc />
        public override void Flush()
        {
        }

        /// <inheritdoc />
        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        /// <inheritdoc />
        public override int Read(byte[] buffer, int offset, int count)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            if (offset > buffer.Length - count)
            {
                throw new ArgumentException("The buffer range is invalid.", nameof(buffer));
            }

            return this.Read(buffer.AsSpan(offset, count));
        }

        /// <inheritdoc />
        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            lock (this.sync)
            {
                if (this.position >= this.plaintextSize || buffer.IsEmpty)
                {
                    return 0;
                }

                var read = this.ReadAtCore(buffer, this.position);
                this.position += read;
                return read;
            }
        }

        /// <summary>
        /// Reads plaintext at an absolute offset without changing the stream position.
        /// </summary>
        /// <param name="buffer">The destination buffer.</param>
        /// <param name="offset">The plaintext offset.</param>
        /// <returns>The number of bytes copied.</returns>
        public int ReadAt(Span<byte> buffer, long offset)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            if (offset < 0 || offset > this.plaintextSize)
            {
                throw new ArgumentOutOfRangeException(nameof(offset));
            }

            if (buffer.IsEmpty || offset == this.plaintextSize)
            {
                return 0;
            }

            lock (this.sync)
            {
                return this.ReadAtCore(buffer, offset);
            }
        }

        /// <summary>
        /// Reads plaintext at an absolute offset without changing the stream position.
        /// </summary>
        /// <param name="buffer">The destination buffer.</param>
        /// <param name="offset">The destination buffer offset.</param>
        /// <param name="count">The number of bytes to read.</param>
        /// <param name="position">The plaintext offset.</param>
        /// <returns>The number of bytes copied.</returns>
        public int ReadAt(
            byte[] buffer,
            int offset,
            int count,
            long position)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            if (offset > buffer.Length - count)
            {
                throw new ArgumentException("The buffer range is invalid.", nameof(buffer));
            }

            return this.ReadAt(buffer.AsSpan(offset, count), position);
        }

        /// <inheritdoc />
        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(this.Read(buffer, offset, count));
        }

        /// <inheritdoc />
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.CodeQuality", "RS0027", Justification = "Published optional-parameter overload is retained for compatibility.")]
        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(this.Read(buffer.Span));
        }

        /// <inheritdoc />
        public override long Seek(long offset, SeekOrigin origin)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            long next;
            switch (origin)
            {
                case SeekOrigin.Begin:
                    next = offset;
                    break;
                case SeekOrigin.Current:
                    next = this.position + offset;
                    break;
                case SeekOrigin.End:
                    next = this.plaintextSize + offset;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(origin));
            }

            this.Position = next;
            return this.position;
        }

        /// <inheritdoc />
        public override void SetLength(long value)
        {
            throw new NotSupportedException();
        }

        /// <inheritdoc />
        public override void Write(byte[] buffer, int offset, int count)
        {
            throw new NotSupportedException();
        }

        /// <inheritdoc />
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            throw new NotSupportedException();
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            CryptographicOperations.ZeroMemory(this.payloadKey);
            CryptographicOperations.ZeroMemory(this.encrypted);
            CryptographicOperations.ZeroMemory(this.chunkNonce);
            CryptographicOperations.ZeroMemory(this.cache);
            base.Dispose(disposing);
        }

        private static byte[] ReadNonce(Stream source, long offset)
        {
            var originalPosition = source.Position;
            try
            {
                source.Position = offset;
                var nonce = new byte[AgeStreamCipher.NonceSize];
                try
                {
                    AgeStreamCipher.ReadExactly(source, nonce, nonce.Length);
                    return nonce;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(nonce);
                    throw;
                }
            }
            finally
            {
                source.Position = originalPosition;
            }
        }

        private int ReadAtCore(Span<byte> destination, long offset)
        {
            var total = 0;
            while (!destination.IsEmpty && offset < this.plaintextSize)
            {
                var chunkIndex = offset / AgeStreamCipher.ChunkSize;
                if (chunkIndex != this.cachedChunk)
                {
                    this.DecryptChunk(chunkIndex);
                }

                var chunkOffset = (int)(offset - (chunkIndex * AgeStreamCipher.ChunkSize));
                var copied = Math.Min(
                    destination.Length,
                    this.cachedLength - chunkOffset);
                this.cache.AsSpan(chunkOffset, copied).CopyTo(destination);
                destination = destination[copied..];
                offset += copied;
                total += copied;
            }

            return total;
        }

        private void DecryptChunk(long chunkIndex)
        {
            // The cache is only valid for a chunk that decrypted successfully. Drop
            // the identity before touching the buffer so a failure cannot leave the
            // previous chunk's identity pointing at overwritten or zeroed bytes.
            this.cachedChunk = -1;
            this.cachedLength = 0;

            var chunkOffset = this.payloadOffset +
                (chunkIndex * AgeStreamCipher.EncryptedChunkSize);
            var encryptedLength = chunkIndex == this.chunks - 1
                ? this.payloadSize - (chunkIndex * AgeStreamCipher.EncryptedChunkSize)
                : AgeStreamCipher.EncryptedChunkSize;
            var plaintextLength = checked((int)(encryptedLength - AgeStreamCipher.TagSize));
            if (plaintextLength < 0 || plaintextLength > this.cache.Length)
            {
                throw new AgeException("The age payload has an invalid chunk size.");
            }

            this.ReadSourceAt(chunkOffset, this.encrypted, (int)encryptedLength);
            AgeStreamCipher.BuildChunkNonce(
                (ulong)chunkIndex,
                chunkIndex == this.chunks - 1,
                this.chunkNonce);
            try
            {
                using var aead = new ChaCha20Poly1305(this.payloadKey);
                aead.Decrypt(
                    this.chunkNonce,
                    this.encrypted.AsSpan(0, plaintextLength),
                    this.encrypted.AsSpan(plaintextLength, AgeStreamCipher.TagSize),
                    this.cache.AsSpan(0, plaintextLength));
            }
            catch (CryptographicException exception)
            {
                CryptographicOperations.ZeroMemory(this.cache);
                throw new AgeException(
                    "The age payload authentication failed.",
                    exception);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(this.encrypted);
            }

            this.cachedChunk = chunkIndex;
            this.cachedLength = plaintextLength;
        }

        private void ReadSourceAt(long offset, byte[] buffer, int count)
        {
            var originalPosition = this.source.Position;
            try
            {
                this.source.Position = offset;
                AgeStreamCipher.ReadExactly(this.source, buffer, count);
            }
            finally
            {
                this.source.Position = originalPosition;
            }
        }
    }
}
