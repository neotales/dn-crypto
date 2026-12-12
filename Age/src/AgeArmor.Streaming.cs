using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Creates a streaming writer for the age ASCII armor format.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var writer = AgeArmor.CreateWriter(output);
    /// writer.Write(binary);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeArmorWriter : Stream
    {
        private const int LineLength = 64;
        private const int LineBytes = LineLength / 4 * 3;
        private readonly Stream inner;
        private readonly byte[] pending = new byte[LineBytes];
        private int pendingLength;
        private bool closed;
        private bool disposed;
        private Exception? error;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeArmorWriter"/> class.
        /// Initializes a streaming armor writer.
        /// </summary>
        /// <param name="destination">The destination stream.</param>
        public AgeArmorWriter(Stream destination)
        {
            ArgumentNullException.ThrowIfNull(destination);
            if (!destination.CanWrite)
            {
                throw new ArgumentException(
                    "The armor destination stream is not writable.",
                    nameof(destination));
            }

            this.inner = destination;
            this.WriteHeader();
        }

        /// <inheritdoc />
        public override bool CanRead => false;

        /// <inheritdoc />
        public override bool CanSeek => false;

        /// <inheritdoc />
        public override bool CanWrite => !this.closed && !this.disposed;

        /// <inheritdoc />
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc />
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>
        /// Completes the armor stream and writes its end marker.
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
                throw this.error;
            }

            try
            {
                if (this.pendingLength > 0)
                {
                    this.WritePendingLine();
                }

                AgeArmor.WriteAscii(this.inner, AgeArmor.End + "\n");
                this.closed = true;
            }
            catch (Exception exception)
            {
                this.error = exception;
                throw;
            }
        }

        /// <inheritdoc />
        public override void Flush()
        {
            this.inner.Flush();
        }

        /// <inheritdoc />
        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            return this.inner.FlushAsync(cancellationToken);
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
                throw new InvalidOperationException("The armor writer is already closed.");
            }

            if (this.error is not null)
            {
                throw this.error;
            }

            try
            {
                while (!buffer.IsEmpty)
                {
                    var copied = Math.Min(LineBytes - this.pendingLength, buffer.Length);
                    buffer[..copied].CopyTo(this.pending.AsSpan(this.pendingLength));
                    this.pendingLength += copied;
                    buffer = buffer[copied..];
                    if (this.pendingLength == LineBytes)
                    {
                        this.WritePendingLine();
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
            }

            base.Dispose(disposing);
        }

        private void WriteHeader()
        {
            try
            {
                AgeArmor.WriteAscii(this.inner, AgeArmor.Begin + "\n");
            }
            catch (Exception exception)
            {
                this.error = exception;
                throw;
            }
        }

        private void WritePendingLine()
        {
            var encoded = Convert.ToBase64String(this.pending, 0, this.pendingLength);
            try
            {
                AgeArmor.WriteAscii(this.inner, encoded);
                AgeArmor.WriteAscii(this.inner, "\n");
            }
            finally
            {
                Array.Clear(this.pending, 0, this.pendingLength);
                this.pendingLength = 0;
            }
        }
    }

    /// <summary>
    /// Reads the age ASCII armor format without buffering the complete input.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var reader = AgeArmor.CreateReader(input);
    /// reader.CopyTo(output);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed class AgeArmorReader : Stream
    {
        private const int LineLength = 64;
        private const int LineBytes = LineLength / 4 * 3;
        private const int MaximumWhitespace = 1024;
        private const int SourceBufferSize = 4096;
        private const int LineBufferSize = 2048;
        private static readonly byte[] beginBytes = Encoding.ASCII.GetBytes(AgeArmor.Begin);
        private static readonly byte[] endBytes = Encoding.ASCII.GetBytes(AgeArmor.End);
        private readonly Stream input;
        private readonly AgeReadOptions options;
        private readonly byte[] sourceBuffer = new byte[SourceBufferSize];
        private readonly byte[] lineBuffer = new byte[LineBufferSize];
        private readonly byte[] decoded = new byte[LineBytes];
        private int sourceOffset;
        private int sourceCount;
        private int decodedOffset;
        private int decodedCount;
        private long sourceBytesRead;
        private long binaryBytes;
        private long removedWhitespace;
        private bool started;
        private bool finished;
        private bool disposed;
        private Exception? error;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeArmorReader"/> class.
        /// Initializes a streaming armor reader.
        /// </summary>
        /// <param name="source">The armored input stream.</param>
        /// <param name="options">The age resource limits.</param>
        public AgeArmorReader(Stream source, AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(source);
            if (!source.CanRead)
            {
                throw new ArgumentException(
                    "The armor source stream is not readable.",
                    nameof(source));
            }

            this.input = source;
            this.options = options ?? AgeReadOptions.Default;
            this.options.Validate();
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

            if (this.decodedOffset < this.decodedCount)
            {
                var copied = Math.Min(
                    buffer.Length,
                    this.decodedCount - this.decodedOffset);
                this.decoded.AsSpan(this.decodedOffset, copied).CopyTo(buffer);
                this.decodedOffset += copied;
                return copied;
            }

            if (this.finished)
            {
                return 0;
            }

            try
            {
                this.ReadNextChunk();
                if (this.decodedOffset < this.decodedCount)
                {
                    var copied = Math.Min(
                        buffer.Length,
                        this.decodedCount - this.decodedOffset);
                    this.decoded.AsSpan(this.decodedOffset, copied).CopyTo(buffer);
                    this.decodedOffset += copied;
                    return copied;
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
            base.Dispose(disposing);
        }

        private static bool IsWhitespaceOnly(ReadOnlySpan<char> value)
        {
            for (var index = 0; index < value.Length; index++)
            {
                if (!char.IsWhiteSpace(value[index]))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsEnd(ReadOnlySpan<byte> line, int length)
        {
            return length == endBytes.Length &&
                line[..length].SequenceEqual(endBytes);
        }

        private static bool IsBegin(ReadOnlySpan<byte> line, int length)
        {
            return length == beginBytes.Length &&
                line[..length].SequenceEqual(beginBytes);
        }

        private static byte[] DecodeLine(ReadOnlySpan<byte> line)
        {
            if (line.Length % 4 != 0)
            {
                throw new FormatException(
                    "The armored age file is not valid padded Base64.");
            }

            var encoded = Encoding.ASCII.GetString(line);
            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(encoded);
            }
            catch (FormatException exception)
            {
                throw new FormatException(
                    "The armored age file is not valid Base64.",
                    exception);
            }

            if (!string.Equals(Convert.ToBase64String(decoded), encoded, StringComparison.Ordinal))
            {
                throw new FormatException(
                    "The armored age file is not canonical Base64.");
            }

            return decoded;
        }

        private void ReadNextChunk()
        {
            if (!this.started)
            {
                this.ReadHeader();
            }

            var line = this.ReadLine();
            if (IsEnd(this.lineBuffer, line.Length))
            {
                this.ValidateTrailing();
                this.finished = true;
                return;
            }

            if (line.EndOfInput)
            {
                throw new FormatException("The armored age file is missing the end marker.");
            }

            if (line.Length == 0)
            {
                throw new FormatException("The armored age file has an empty body line.");
            }

            if (line.Length > LineLength)
            {
                throw new FormatException("The armored age file has an invalid line length.");
            }

            for (var index = 0; index < line.Length; index++)
            {
                if (this.lineBuffer[index] is (byte)'\r' or (byte)'\n')
                {
                    throw new FormatException(
                        "The armored age file contains an unexpected newline character.");
                }
            }

            var decoded = DecodeLine(this.lineBuffer.AsSpan(0, line.Length));
            if (decoded.Length > LineBytes)
            {
                throw new FormatException("The armored age file has an invalid body line.");
            }

            if (decoded.Length == 0)
            {
                throw new FormatException("The armored age file has an empty body line.");
            }

            if (this.binaryBytes > this.MaximumBinaryBytes - decoded.Length)
            {
                throw new AgeException(
                    "The armored age file exceeds the configured size limit.");
            }

            var isShortLine = decoded.Length < LineBytes;
            if (isShortLine)
            {
                var next = this.ReadLine();
                if (!IsEnd(this.lineBuffer, next.Length))
                {
                    throw new FormatException("The armored age file has an invalid closing line.");
                }

                this.ValidateTrailing();
                this.finished = true;
            }

            decoded.CopyTo(this.decoded, 0);
            this.decodedOffset = 0;
            this.decodedCount = decoded.Length;
            this.binaryBytes += decoded.Length;
        }

        private void ReadHeader()
        {
            while (true)
            {
                var line = this.ReadLine();
                if (line.EndOfInput)
                {
                    throw new FormatException(
                        "The armored age file is missing the begin marker.");
                }

                var text = Encoding.UTF8.GetString(this.lineBuffer, 0, line.Length);
                if (IsWhitespaceOnly(text))
                {
                    this.removedWhitespace += line.Length + 1;
                    if (this.removedWhitespace > MaximumWhitespace)
                    {
                        throw new FormatException(
                            "The armored age file has too much leading whitespace.");
                    }

                    continue;
                }

                if (!IsBegin(this.lineBuffer, line.Length))
                {
                    throw new FormatException(
                        "The armored age file is missing the begin marker.");
                }

                this.started = true;
                return;
            }
        }

        private void ValidateTrailing()
        {
            var trailing = new byte[MaximumWhitespace];
            var count = 0;
            while (count < trailing.Length)
            {
                var value = this.ReadSourceByte();
                if (value < 0)
                {
                    break;
                }

                trailing[count++] = (byte)value;
            }

            if (count == trailing.Length)
            {
                throw new FormatException(
                    "The armored age file has too much trailing whitespace.");
            }

            var text = Encoding.UTF8.GetString(trailing, 0, count);
            for (var index = 0; index < text.Length; index++)
            {
                if (!char.IsWhiteSpace(text[index]))
                {
                    throw new FormatException(
                        "The armored age file has trailing data.");
                }
            }
        }

        private LineResult ReadLine()
        {
            var length = 0;
            var sawEnd = false;
            while (true)
            {
                var value = this.ReadSourceByte();
                if (value < 0)
                {
                    sawEnd = true;
                    break;
                }

                if (value == '\n')
                {
                    break;
                }

                if (length == this.lineBuffer.Length)
                {
                    throw new FormatException("The armored age file has an invalid line length.");
                }

                this.lineBuffer[length++] = (byte)value;
            }

            if (length > 0 && this.lineBuffer[length - 1] == '\r')
            {
                length--;
            }

            if (length == 0 && sawEnd)
            {
                return new LineResult(length, true);
            }

            return new LineResult(length, sawEnd);
        }

        private int ReadSourceByte()
        {
            if (this.sourceOffset == this.sourceCount)
            {
                this.sourceCount = this.input.Read(
                    this.sourceBuffer,
                    0,
                    this.sourceBuffer.Length);
                this.sourceOffset = 0;
                if (this.sourceCount == 0)
                {
                    return -1;
                }
            }

            this.sourceBytesRead++;
            if (this.sourceBytesRead > this.MaximumArmoredCharacters)
            {
                throw new AgeException(
                    "The armored age file exceeds the configured size limit.");
            }

            return this.sourceBuffer[this.sourceOffset++];
        }

        private long MaximumArmoredCharacters => AgeArmor.MaximumArmoredCharacters(this.options);

        private long MaximumBinaryBytes =>
            (long)this.options.MaxPayloadBytes + this.options.MaxHeaderBytes;

        private readonly record struct LineResult(int Length, bool EndOfInput);
    }
}
