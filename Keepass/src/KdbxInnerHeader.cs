using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// Which inner random stream a KDBX file uses to obfuscate its protected values.
    /// </summary>
    public enum KdbxInnerRandomStreamId : uint
    {
        /// <summary>
        /// Salsa20, which is what KDBX 3 and KDBX 4 both use by default.
        /// </summary>
        Salsa20 = 2,

        /// <summary>
        /// ChaCha20, which KDBX 4.1 added and KeePassXC writes by default.
        /// </summary>
        ChaCha20 = 3,
    }

    /// <summary>
    /// The KDBX inner header: the inner random stream identifier, its key, and the
    /// pool of protected binaries every entry and group refers to.
    /// </summary>
    /// <remarks>
    /// The inner header is the first thing in the decrypted payload. It names the
    /// inner random stream, gives its key, and carries the binary pool. The binaries
    /// are already transformed by the inner stream when they arrive here and are
    /// transformed back when the header is written, so a caller holding a
    /// <see cref="BinaryPool"/> record sees plaintext.
    /// <para>
    /// This type owns the stream key and clears it on disposal, and it owns the
    /// pool and disposes it. Both are needed: the pool holds attachment bytes, which
    /// are frequently exactly the secret a database exists to protect.
    /// </para>
    /// </remarks>
    public sealed class KdbxInnerHeader : IDisposable
    {
        private readonly byte[] randomStreamKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxInnerHeader"/> class.
        /// </summary>
        /// <param name="randomStreamId">Which inner random stream the payload uses.</param>
        /// <param name="randomStreamKey">
        /// The stream key. It may be any non-empty length, because the format hashes
        /// it rather than storing a fixed-width key.
        /// </param>
        /// <exception cref="ArgumentException"><paramref name="randomStreamKey"/> is empty.</exception>
        public KdbxInnerHeader(KdbxInnerRandomStreamId randomStreamId, ReadOnlySpan<byte> randomStreamKey)
        {
            if (randomStreamKey.IsEmpty)
            {
                throw new ArgumentException("An inner random stream key is required.", nameof(randomStreamKey));
            }

            this.RandomStreamId = randomStreamId;
            this.randomStreamKey = randomStreamKey.ToArray();
        }

        /// <summary>
        /// Gets which inner random stream the payload uses.
        /// </summary>
        public KdbxInnerRandomStreamId RandomStreamId
        {
            get;
        }

        /// <summary>
        /// Gets a view of the stream key this header holds. The bytes belong to this
        /// instance and are cleared when it is disposed.
        /// </summary>
        public ReadOnlyMemory<byte> RandomStreamKey => this.randomStreamKey;

        /// <summary>
        /// Gets the pool of protected binaries this payload carries. Disposing the
        /// header disposes the pool.
        /// </summary>
        public KeePassBinaryPool BinaryPool { get; } = new();

        /// <summary>
        /// Reads an inner header from a buffer.
        /// </summary>
        /// <param name="data">The buffer beginning at the payload's first byte.</param>
        /// <param name="options">The limits the field and binary sizes are checked against.</param>
        /// <param name="consumed">The number of bytes the header occupied. The XML document begins there.</param>
        /// <returns>The header that was read, which the caller is responsible for disposing.</returns>
        /// <exception cref="KdbxFormatException">
        /// The header is truncated, a field length is negative, a binary is over a
        /// limit, a protected binary arrives before the stream identifier or key, a
        /// required field is missing, the terminator is not empty, or a field
        /// identifier is not one of 1, 2 or 3.
        /// </exception>
        public static KdbxInnerHeader Read(ReadOnlySpan<byte> data, KdbxReadOptions options, out int consumed)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            var offset = 0;
            KdbxInnerRandomStreamId? streamId = null;
            byte[]? streamKey = null;
            IKdbxInnerStream? innerStream = null;
            var binaries = new List<(byte[] data, bool isProtected)>();
            var totalBinaryBytes = 0;
            while (true)
            {
                if (offset > data.Length - 5)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX inner header is truncated.");
                }

                var id = data[offset++];
                var length = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4));
                offset += 4;
                if (length < 0 || offset > data.Length - length)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX inner header field length.");
                }

                var value = data.Slice(offset, length);
                offset += length;
                if (id == 0)
                {
                    if (!value.IsEmpty)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX inner header terminator must be empty.");
                    }

                    break;
                }

                switch (id)
                {
                    case 1:
                        if (value.Length != 4)
                        {
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid inner random stream ID.");
                        }

                        streamId = (KdbxInnerRandomStreamId)BinaryPrimitives.ReadUInt32LittleEndian(value);
                        break;
                    case 2:
                        streamKey = value.ToArray();
                        break;
                    case 3:
                        if (value.IsEmpty || value.Length - 1 > options.MaxAttachmentBytes)
                        {
                            throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The inner binary exceeds the configured limit.");
                        }

                        totalBinaryBytes += value.Length - 1;
                        if (totalBinaryBytes > options.MaxTotalBinaryBytes)
                        {
                            throw new KdbxFormatException(
                                KdbxFailureKind.ResourceLimit,
                                "The inner binaries exceed the configured total limit.");
                        }

                        var isProtected = (value[0] & 1) != 0;
                        var binary = value[1..].ToArray();
                        if (isProtected)
                        {
                            innerStream ??= KdbxInnerStream.Create(
                                streamId ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "An inner random stream ID is required before binary data."),
                                streamKey ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "An inner random stream key is required before binary data."));
                            innerStream.Transform(binary);
                        }

                        binaries.Add((binary, isProtected));
                        break;
                    default:
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX inner header field.");
                }
            }

            innerStream?.Dispose();
            try
            {
                if (!streamId.HasValue)
                {
                    throw new KdbxFormatException(
                        KdbxFailureKind.Malformed,
                        "An inner random stream ID is required.");
                }

                if (streamKey is null)
                {
                    throw new KdbxFormatException(
                        KdbxFailureKind.Malformed,
                        "An inner random stream key is required.");
                }

                var header = new KdbxInnerHeader(streamId.Value, streamKey);
                foreach (var binary in binaries)
                {
                    header.BinaryPool.Add(binary.data, binary.isProtected);
                }

                consumed = offset;
                return header;
            }
            finally
            {
                foreach (var binary in binaries)
                {
                    CryptographicOperations.ZeroMemory(binary.data);
                }

                if (streamKey is not null)
                {
                    CryptographicOperations.ZeroMemory(streamKey);
                }
            }
        }

        /// <summary>
        /// Reads an inner header from a stream, without buffering the whole payload.
        /// </summary>
        /// <param name="stream">The decrypted payload.</param>
        /// <param name="options">The limits the field and binary sizes are checked against.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>
        /// The header that was read, which the caller is responsible for disposing.
        /// The stream is positioned at the first byte after the header.
        /// </returns>
        /// <exception cref="KdbxFormatException">
        /// The header is truncated, a field length is negative, a binary or field is
        /// over a limit, a protected binary arrives before the stream identifier or
        /// key, a required field is missing, the terminator is not empty, or a field
        /// identifier is not one of 1, 2 or 3.
        /// </exception>
        public static async Task<KdbxInnerHeader> ReadAsync(Stream stream, KdbxReadOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(stream);
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();

            KdbxInnerRandomStreamId? streamId = null;
            byte[]? streamKey = null;
            IKdbxInnerStream? innerStream = null;
            var binaries = new List<(byte[] data, bool isProtected)>();
            var values = new List<byte[]>();
            var totalBinaryBytes = 0;
            var prefix = new byte[5];
            var parsed = false;
            try
            {
                while (true)
                {
                    await ReadExactAsync(stream, prefix, cancellationToken);
                    var id = prefix[0];
                    var length = BinaryPrimitives.ReadInt32LittleEndian(prefix.AsSpan(1));
                    if (length < 0)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX inner header field length.");
                    }

                    if (id == 3)
                    {
                        if (length == 0 || length - 1 > options.MaxAttachmentBytes)
                        {
                            throw new KdbxFormatException(
                                KdbxFailureKind.ResourceLimit,
                                "The inner binary exceeds the configured limit.");
                        }
                    }
                    else if (length > options.MaxHeaderBytes)
                    {
                        throw new KdbxFormatException(
                            KdbxFailureKind.ResourceLimit,
                            "The KDBX inner header field exceeds the configured limit.");
                    }

                    var value = length == 0 ? [] : new byte[length];
                    if (length > 0)
                    {
                        values.Add(value);
                        await ReadExactAsync(stream, value, cancellationToken);
                    }

                    if (id == 0)
                    {
                        if (value.Length != 0)
                        {
                            throw new KdbxFormatException(
                                KdbxFailureKind.Malformed,
                                "The KDBX inner header terminator must be empty.");
                        }

                        break;
                    }

                    switch (id)
                    {
                        case 1:
                            if (value.Length != 4)
                            {
                                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid inner random stream ID.");
                            }

                            streamId = (KdbxInnerRandomStreamId)BinaryPrimitives
                                .ReadUInt32LittleEndian(value);
                            break;
                        case 2:
                            streamKey = value;
                            break;
                        case 3:
                            totalBinaryBytes += value.Length - 1;
                            if (totalBinaryBytes > options.MaxTotalBinaryBytes)
                            {
                                throw new KdbxFormatException(
                                    KdbxFailureKind.ResourceLimit,
                                    "The inner binaries exceed the configured total limit.");
                            }

                            var isProtected = (value[0] & 1) != 0;
                            var binary = value[1..];
                            values.Add(binary);
                            if (isProtected)
                            {
                                var randomStreamId = streamId
                                    ?? throw new KdbxFormatException(
                                        KdbxFailureKind.Malformed,
                                        "An inner random stream ID is required before binary data.");
                                var randomStreamKey = streamKey
                                    ?? throw new KdbxFormatException(
                                        KdbxFailureKind.Malformed,
                                        "An inner random stream key is required before binary data.");
                                innerStream ??= KdbxInnerStream.Create(randomStreamId, randomStreamKey);
                                innerStream.Transform(binary);
                            }

                            binaries.Add((binary, isProtected));
                            break;
                        default:
                            throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX inner header field.");
                    }
                }

                parsed = true;
            }
            finally
            {
                innerStream?.Dispose();
                if (!parsed)
                {
                    foreach (var value in values)
                    {
                        CryptographicOperations.ZeroMemory(value);
                    }
                }
            }

            try
            {
                var header = new KdbxInnerHeader(
                    streamId ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "An inner random stream ID is required."),
                    streamKey ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "An inner random stream key is required."));
                foreach (var binary in binaries)
                {
                    header.BinaryPool.Add(binary.data, binary.isProtected);
                }

                return header;
            }
            finally
            {
                foreach (var value in values)
                {
                    CryptographicOperations.ZeroMemory(value);
                }
            }
        }

        /// <summary>
        /// Serialises this header, transforming every protected binary back into the
        /// inner stream.
        /// </summary>
        /// <returns>The bytes to write at the head of the payload.</returns>
        public byte[] Write()
        {
            using var stream = new MemoryStream();
            using var innerStream = KdbxInnerStream.Create(this.RandomStreamId, this.RandomStreamKey.Span);
            WriteField(stream, 1, BitConverter.GetBytes((uint)this.RandomStreamId));
            WriteField(stream, 2, this.RandomStreamKey.Span);
            foreach (var binary in this.BinaryPool.Records)
            {
                var value = new byte[binary.Length + 1];
                try
                {
                    value[0] = binary.IsProtected ? (byte)1 : (byte)0;
                    binary.CopyTo(value.AsSpan(1));
                    if (binary.IsProtected)
                    {
                        innerStream.Transform(value.AsSpan(1));
                    }

                    WriteField(stream, 3, value);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(value);
                }
            }

            WriteField(stream, 0, []);
            return stream.ToArray();
        }

        /// <summary>
        /// Clears the stream key and disposes the binary pool. Disposing twice is
        /// harmless.
        /// </summary>
        public void Dispose()
        {
            this.BinaryPool.Dispose();
            CryptographicOperations.ZeroMemory(this.randomStreamKey);
        }

        private static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer[offset..], cancellationToken);
                if (read == 0)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX inner header is truncated.");
                }

                offset += read;
            }
        }

        private static void WriteField(Stream stream, byte id, ReadOnlySpan<byte> value)
        {
            stream.WriteByte(id);
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, value.Length);
            stream.Write(length);
            stream.Write(value);
        }
    }
}
