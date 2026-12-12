using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Reads an age v1 encrypted stream from a plaintext source.
    /// </summary>
    /// <remarks>
    /// The reader emits the header and payload nonce before streaming the
    /// authenticated STREAM chunks. It never buffers the complete source.
    /// <example>
    /// <code lang="csharp">
    /// using var encrypted = AgeFile.EncryptReader(plaintext, recipients);
    /// encrypted.CopyTo(output);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeEncryptionReader : Stream
    {
        private readonly Stream input;
        private readonly byte[] fileKey;
        private readonly byte[] payloadKey;
        private readonly byte[] header;
        private readonly byte[] nonce = new byte[AgeStreamCipher.NonceSize];
        private readonly byte[] sourceBuffer = new byte[AgeStreamCipher.ChunkSize + 1];
        private readonly byte[] encrypted = new byte[AgeStreamCipher.EncryptedChunkSize];
        private readonly byte[] chunkNonce = new byte[12];
        private int headerOffset;
        private int nonceOffset;
        private int encryptedOffset;
        private int encryptedCount;
        private bool sourceEnded;
        private bool hasLookahead;
        private byte lookahead;
        private bool finished;
        private bool disposed;
        private ulong counter;
        private Exception? error;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeEncryptionReader"/> class,
        /// stores the header for range requests, and derives the payload key from a
        /// fresh file nonce.
        /// </summary>
        /// <param name="input">The destination the ciphertext chunks are written to.</param>
        /// <param name="header">The complete age header.</param>
        /// <param name="fileKey">The 16-byte file key the header was built for.</param>
        internal AgeEncryptionReader(
            Stream input,
            string header,
            byte[] fileKey)
        {
            this.input = input;
            this.fileKey = fileKey;
            this.header = Encoding.ASCII.GetBytes(header);
            try
            {
                RandomNumberGenerator.Fill(this.nonce);
                this.payloadKey = CryptoPrimitives.Hkdf(
                    this.fileKey,
                    this.nonce,
                    "payload");
            }
            catch
            {
                CryptographicOperations.ZeroMemory(this.fileKey);
                this.payloadKey = [];
                throw;
            }
        }

        /// <inheritdoc />
        public override bool CanRead => !this.disposed;

        /// <inheritdoc />
        public override bool CanSeek => false;

        /// <inheritdoc />
        public override bool CanWrite => false;

        /// <inheritdoc />
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc />
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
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
            if (buffer.IsEmpty)
            {
                return 0;
            }

            if (this.error is not null)
            {
                throw this.error;
            }

            try
            {
                if (this.headerOffset < this.header.Length)
                {
                    var copied = Math.Min(
                        buffer.Length,
                        this.header.Length - this.headerOffset);
                    this.header.AsSpan(this.headerOffset, copied).CopyTo(buffer);
                    this.headerOffset += copied;
                    return copied;
                }

                if (this.nonceOffset < this.nonce.Length)
                {
                    var copied = Math.Min(
                        buffer.Length,
                        this.nonce.Length - this.nonceOffset);
                    this.nonce.AsSpan(this.nonceOffset, copied).CopyTo(buffer);
                    this.nonceOffset += copied;
                    return copied;
                }

                if (this.encryptedOffset < this.encryptedCount)
                {
                    return this.CopyEncrypted(buffer);
                }

                if (this.finished)
                {
                    return 0;
                }

                this.ReadSourceChunk();
                if (this.encryptedOffset < this.encryptedCount)
                {
                    return this.CopyEncrypted(buffer);
                }

                return 0;
            }
            catch (Exception exception)
            {
                this.error = exception;
                throw;
            }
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
            throw new NotSupportedException();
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
            this.disposed = true;
            CryptographicOperations.ZeroMemory(this.fileKey);
            CryptographicOperations.ZeroMemory(this.payloadKey);
            CryptographicOperations.ZeroMemory(this.nonce);
            CryptographicOperations.ZeroMemory(this.sourceBuffer);
            CryptographicOperations.ZeroMemory(this.encrypted);
            CryptographicOperations.ZeroMemory(this.chunkNonce);
            base.Dispose(disposing);
        }

        private int CopyEncrypted(Span<byte> destination)
        {
            var copied = Math.Min(
                destination.Length,
                this.encryptedCount - this.encryptedOffset);
            this.encrypted.AsSpan(this.encryptedOffset, copied).CopyTo(destination);
            this.encryptedOffset += copied;
            if (this.encryptedOffset == this.encryptedCount)
            {
                CryptographicOperations.ZeroMemory(this.encrypted);
            }

            return copied;
        }

        private void ReadSourceChunk()
        {
            var length = 0;
            if (this.hasLookahead)
            {
                this.sourceBuffer[length++] = this.lookahead;
                this.hasLookahead = false;
            }

            while (!this.sourceEnded && length < this.sourceBuffer.Length)
            {
                var read = this.input.Read(
                    this.sourceBuffer,
                    length,
                    this.sourceBuffer.Length - length);
                if (read == 0)
                {
                    this.sourceEnded = true;
                    break;
                }

                length += read;
            }

            var isFinal = length <= AgeStreamCipher.ChunkSize;
            var plaintextLength = isFinal ? length : AgeStreamCipher.ChunkSize;
            if (!isFinal)
            {
                this.lookahead = this.sourceBuffer[AgeStreamCipher.ChunkSize];
                this.hasLookahead = true;
            }

            this.EncryptChunk(plaintextLength, isFinal);
            CryptographicOperations.ZeroMemory(this.sourceBuffer);
        }

        private void EncryptChunk(int plaintextLength, bool isFinal)
        {
            AgeStreamCipher.BuildChunkNonce(
                this.counter,
                isFinal,
                this.chunkNonce);
            using var aead = new ChaCha20Poly1305(this.payloadKey);
            aead.Encrypt(
                this.chunkNonce,
                this.sourceBuffer.AsSpan(0, plaintextLength),
                this.encrypted.AsSpan(0, plaintextLength),
                this.encrypted.AsSpan(plaintextLength, AgeStreamCipher.TagSize));

            this.encryptedOffset = 0;
            this.encryptedCount = plaintextLength + AgeStreamCipher.TagSize;
            this.counter++;
            this.finished = isFinal;
        }
    }
}
