using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// Writes an age v1 encrypted stream incrementally.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var writer = AgeFile.CreateEncryptor(output, recipients);
    /// writer.Write(plaintext);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeEncryptionStream : Stream
    {
        private readonly Stream output;
        private readonly Stream destination;
        private readonly AgeArmorWriter? armor;
        private readonly byte[] fileKey;
        private readonly byte[] payloadKey;
        private readonly byte[] plaintext = new byte[AgeStreamCipher.ChunkSize];
        private readonly byte[] ciphertext = new byte[AgeStreamCipher.EncryptedChunkSize];
        private readonly byte[] chunkNonce = new byte[12];
        private int pendingLength;
        private ulong counter;
        private bool closed;
        private bool disposed;
        private Exception? error;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeEncryptionStream"/> class,
        /// writes the header, and derives the payload key from a fresh file nonce.
        /// </summary>
        /// <param name="output">The stream the age file is written to.</param>
        /// <param name="header">The complete age header, terminator and MAC included.</param>
        /// <param name="fileKey">The 16-byte file key the header was built for.</param>
        /// <param name="armored">Whether to encode the output as ASCII armor.</param>
        internal AgeEncryptionStream(
            Stream output,
            string header,
            byte[] fileKey,
            bool armored)
        {
            this.output = output;
            this.fileKey = fileKey;
            try
            {
                this.armor = armored ? AgeArmor.CreateWriter(output) : null;
                this.destination = this.armor ?? output;
                AgeArmor.WriteAscii(this.destination, header);
                var nonce = new byte[AgeStreamCipher.NonceSize];
                try
                {
                    RandomNumberGenerator.Fill(nonce);
                    AgeArmor.WriteAll(this.destination, nonce, 0, nonce.Length);
                    this.payloadKey = CryptoPrimitives.Hkdf(
                        this.fileKey,
                        nonce,
                        "payload");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(nonce);
                }
            }
            catch
            {
                CryptographicOperations.ZeroMemory(this.fileKey);
                this.payloadKey = [];
                throw;
            }
        }

        /// <inheritdoc />
        public override bool CanRead => false;

        /// <inheritdoc />
        public override bool CanSeek => false;

        /// <inheritdoc />
        public override bool CanWrite =>
            !this.closed && !this.disposed && this.error is null;

        /// <inheritdoc />
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc />
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>
        /// Writes the final STREAM chunk and completes the age file.
        /// </summary>
        public void Complete()
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            if (this.closed)
            {
                return;
            }

            if (this.error is not null)
            {
                this.ZeroSecrets();
                throw this.error;
            }

            try
            {
                this.EncryptChunk(isFinal: true);
                this.armor?.Complete();
                this.closed = true;
            }
            catch (Exception exception)
            {
                this.error = exception;
                throw;
            }
            finally
            {
                this.ZeroSecrets();
            }
        }

        /// <inheritdoc />
        public override void Flush()
        {
            this.output.Flush();
        }

        /// <inheritdoc />
        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            return this.output.FlushAsync(cancellationToken);
        }

        /// <inheritdoc />
        public override int Read(byte[] buffer, int offset, int count)
        {
            throw new NotSupportedException();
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
            ArgumentNullException.ThrowIfNull(buffer);
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            if (offset > buffer.Length - count)
            {
                throw new ArgumentException("The buffer range is invalid.", nameof(buffer));
            }

            this.Write(buffer.AsSpan(offset, count));
        }

        /// <inheritdoc />
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            if (!this.CanWrite)
            {
                throw new InvalidOperationException("The age encryption stream is closed.");
            }

            try
            {
                while (!buffer.IsEmpty)
                {
                    var copied = Math.Min(
                        AgeStreamCipher.ChunkSize - this.pendingLength,
                        buffer.Length);
                    buffer[..copied].CopyTo(
                        this.plaintext.AsSpan(this.pendingLength));
                    this.pendingLength += copied;
                    buffer = buffer[copied..];
                    if (this.pendingLength == AgeStreamCipher.ChunkSize &&
                        !buffer.IsEmpty)
                    {
                        this.EncryptChunk(isFinal: false);
                    }
                }
            }
            catch (Exception exception)
            {
                this.error = exception;
                throw;
            }
        }

        /// <inheritdoc />
        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            return this.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        /// <inheritdoc />
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.CodeQuality", "RS0027", Justification = "Published optional-parameter overload is retained for compatibility.")]
        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            this.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (disposing && !this.disposed && !this.closed)
            {
                try
                {
                    this.Complete();
                }
                finally
                {
                    this.disposed = true;
                }
            }
            else
            {
                this.disposed = true;
                this.ZeroSecrets();
            }

            base.Dispose(disposing);
        }

        private void EncryptChunk(bool isFinal)
        {
            AgeStreamCipher.BuildChunkNonce(
                this.counter,
                isFinal,
                this.chunkNonce);
            using var aead = new ChaCha20Poly1305(this.payloadKey);
            aead.Encrypt(
                this.chunkNonce,
                this.plaintext.AsSpan(0, this.pendingLength),
                this.ciphertext.AsSpan(0, this.pendingLength),
                this.ciphertext.AsSpan(this.pendingLength, AgeStreamCipher.TagSize));
            AgeArmor.WriteAll(
                this.destination,
                this.ciphertext,
                0,
                this.pendingLength + AgeStreamCipher.TagSize);
            CryptographicOperations.ZeroMemory(this.plaintext);
            CryptographicOperations.ZeroMemory(this.ciphertext);
            CryptographicOperations.ZeroMemory(this.chunkNonce);
            this.pendingLength = 0;
            this.counter++;
        }

        private void ZeroSecrets()
        {
            CryptographicOperations.ZeroMemory(this.fileKey);
            CryptographicOperations.ZeroMemory(this.payloadKey);
            CryptographicOperations.ZeroMemory(this.plaintext);
            CryptographicOperations.ZeroMemory(this.ciphertext);
            CryptographicOperations.ZeroMemory(this.chunkNonce);
        }
    }
}
