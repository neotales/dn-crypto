using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// Reads and authenticates an age v1 payload incrementally.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var reader = AgeFile.DecryptReader(input, identities);
    /// reader.CopyTo(output);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeDecryptionStream : Stream
    {
        private readonly Stream input;
        private readonly bool ownsInput;
        private readonly byte[] payloadKey;
        private readonly byte[] encrypted = new byte[AgeStreamCipher.EncryptedChunkSize];
        private readonly byte[] plaintext = new byte[AgeStreamCipher.ChunkSize];
        private readonly byte[] chunkNonce = new byte[12];
        private readonly AgeReadOptions options;
        private int plaintextOffset;
        private int plaintextCount;
        private ulong counter;
        private long totalPlaintext;
        private bool finished;
        private bool disposed;
        private Exception? error;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeDecryptionStream"/> class and
        /// reads the file nonce the payload key is derived from.
        /// </summary>
        /// <param name="input">The binary age file, positioned after the header.</param>
        /// <param name="ownsInput">Whether disposing this stream disposes <paramref name="input"/>.</param>
        /// <param name="fileKey">The 16-byte file key recovered from the header.</param>
        /// <param name="options">The bounds applied while reading the payload.</param>
        /// <exception cref="AgeException">The file nonce is missing.</exception>
        internal AgeDecryptionStream(
            Stream input,
            bool ownsInput,
            byte[] fileKey,
            AgeReadOptions options)
        {
            this.input = input;
            this.ownsInput = ownsInput;
            this.options = options;
            var nonce = new byte[AgeStreamCipher.NonceSize];
            try
            {
                AgeStreamCipher.ReadExactly(this.input, nonce, nonce.Length);
                this.payloadKey = CryptoPrimitives.Hkdf(fileKey, nonce, "payload");
            }
            catch
            {
                CryptographicOperations.ZeroMemory(fileKey);
                if (this.ownsInput)
                {
                    this.input.Dispose();
                }

                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fileKey);
                CryptographicOperations.ZeroMemory(nonce);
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

            if (this.plaintextOffset < this.plaintextCount)
            {
                var copied = Math.Min(
                    buffer.Length,
                    this.plaintextCount - this.plaintextOffset);
                this.plaintext.AsSpan(this.plaintextOffset, copied).CopyTo(buffer);
                this.plaintextOffset += copied;
                return copied;
            }

            if (this.finished)
            {
                return 0;
            }

            try
            {
                this.ReadChunk();
                if (this.plaintextOffset == this.plaintextCount)
                {
                    return 0;
                }

                var copied = Math.Min(
                    buffer.Length,
                    this.plaintextCount - this.plaintextOffset);
                this.plaintext.AsSpan(this.plaintextOffset, copied).CopyTo(buffer);
                this.plaintextOffset += copied;
                return copied;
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
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            CryptographicOperations.ZeroMemory(this.payloadKey);
            CryptographicOperations.ZeroMemory(this.encrypted);
            CryptographicOperations.ZeroMemory(this.plaintext);
            CryptographicOperations.ZeroMemory(this.chunkNonce);
            if (disposing && this.ownsInput)
            {
                this.input.Dispose();
            }

            base.Dispose(disposing);
        }

        private void ReadChunk()
        {
            var read = AgeStreamCipher.ReadAtMost(
                this.input,
                this.encrypted,
                this.encrypted.Length);
            if (read == 0)
            {
                throw new AgeException("The age payload ended before the final chunk.");
            }

            if (read < AgeStreamCipher.TagSize)
            {
                throw new AgeException("The age payload chunk is truncated.");
            }

            var plaintextLength = read - AgeStreamCipher.TagSize;
            if (plaintextLength == 0 && this.counter != 0)
            {
                throw new AgeException("The age payload contains an empty non-final chunk.");
            }

            if (plaintextLength > (long)this.options.MaxPayloadBytes - this.totalPlaintext)
            {
                throw new AgeException("The age payload exceeds the configured limit.");
            }

            var isFinal = read < this.encrypted.Length;
            var effectiveFinal = isFinal;
            var authenticated = this.TryDecrypt(plaintextLength, isFinal);
            if (!authenticated && !isFinal)
            {
                effectiveFinal = true;
                authenticated = this.TryDecrypt(plaintextLength, isFinal: true);
            }

            if (!authenticated)
            {
                throw new AgeException("The age payload authentication failed.");
            }

            if (effectiveFinal)
            {
                if (this.input.ReadByte() >= 0)
                {
                    throw new AgeException("The age payload has trailing data.");
                }

                this.finished = true;
            }
            else
            {
                this.counter++;
            }

            this.totalPlaintext += plaintextLength;
            this.plaintextOffset = 0;
            this.plaintextCount = plaintextLength;
        }

        private bool TryDecrypt(int plaintextLength, bool isFinal)
        {
            AgeStreamCipher.BuildChunkNonce(
                this.counter,
                isFinal,
                this.chunkNonce);
            try
            {
                using var aead = new ChaCha20Poly1305(this.payloadKey);
                aead.Decrypt(
                    this.chunkNonce,
                    this.encrypted.AsSpan(0, plaintextLength),
                    this.encrypted.AsSpan(plaintextLength, AgeStreamCipher.TagSize),
                    this.plaintext.AsSpan(0, plaintextLength));
                return true;
            }
            catch (CryptographicException)
            {
                CryptographicOperations.ZeroMemory(this.plaintext);
                return false;
            }
        }
    }
}
