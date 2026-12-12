using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX outer header: the unencrypted field table at the top of the file that
    /// names the cipher, the compression, the seeds, the initialisation vector and the
    /// key derivation function.
    /// </summary>
    /// <remarks>
    /// The header is deliberately not secret. It is hashed and HMAC'd so that it
    /// cannot be altered without detection, but it is readable, which is why a
    /// database reveals its KDF, its round count and its cipher to anybody holding
    /// the file.
    /// <para>
    /// The field identifiers are the format's: 2 is the cipher UUID, 3 the
    /// compression flags, 4 the master seed, 5 the KDBX 3 transform seed, 6 the
    /// KDBX 3 transform round count, 7 the initialisation vector, 8 the inner
    /// protected stream key, 9 the inner stream start bytes, 10 the inner random
    /// stream identifier, 11 the KDF parameters and 12 the public custom data. A
    /// field identifier this library does not recognise is skipped rather than
    /// refused, because a file written by a newer tool may carry one.
    /// </para>
    /// </remarks>
    public sealed class KdbxOuterHeader
    {
        private const uint Signature1 = 0x9AA2D903;
        private const uint Signature2 = 0xB54BFB67;
        private const uint Version30 = 0x00030000;
        private const uint Version41 = 0x00040001;

        /// <summary>
        /// Gets the version field: 0x00030000 or 0x00030001 for KDBX 3, 0x00040000 or
        /// 0x00040001 for KDBX 4.
        /// </summary>
        public uint Version
        {
            get; private init;
        }

        /// <summary>
        /// Gets the 16-byte UUID of the outer cipher, AES-CBC or ChaCha20.
        /// </summary>
        public required byte[] CipherId
        {
            get; init;
        }

        /// <summary>
        /// Gets the compression: 0 for none, 1 for gzip.
        /// </summary>
        public uint CompressionFlags
        {
            get; init;
        }

        /// <summary>
        /// Gets the 32-byte master seed, which is half of the cipher key material.
        /// </summary>
        public required byte[] MasterSeed
        {
            get; init;
        }

        /// <summary>
        /// Gets the initialisation vector: 16 bytes for AES-CBC, 12 for ChaCha20.
        /// </summary>
        public required byte[] EncryptionIv
        {
            get; init;
        }

        /// <summary>
        /// Gets the serialised key derivation parameters: a KDBX 4 variant
        /// dictionary, or empty for KDBX 3, which uses the separate transform seed
        /// and round count.
        /// </summary>
        public required byte[] KdfParameters
        {
            get; init;
        }

        /// <summary>
        /// Gets the 32-byte KDBX 3 AES-KDF transform seed, or <see langword="null"/>
        /// for a KDBX 4 file.
        /// </summary>
        public byte[]? TransformSeed
        {
            get; init;
        }

        /// <summary>
        /// Gets the KDBX 3 AES-KDF round count, or zero for a KDBX 4 file.
        /// </summary>
        public ulong TransformRounds
        {
            get; init;
        }

        /// <summary>
        /// Gets the KDBX 3 inner protected stream key, or <see langword="null"/> for a
        /// KDBX 4 file, which carries it in the inner header instead.
        /// </summary>
        public byte[]? ProtectedStreamKey
        {
            get; init;
        }

        /// <summary>
        /// Gets the 32 KDBX 3 inner stream start bytes, or <see langword="null"/> for
        /// a KDBX 4 file.
        /// </summary>
        public byte[]? StreamStartBytes
        {
            get; init;
        }

        /// <summary>
        /// Gets the KDBX 3 inner random stream identifier, or
        /// <see langword="null"/> for a KDBX 4 file.
        /// </summary>
        public uint? InnerRandomStreamId
        {
            get; init;
        }

        /// <summary>
        /// Gets a value indicating whether this is a KDBX 3 file, whose payload is
        /// framed in SHA-256 hashed blocks rather than HMAC blocks.
        /// </summary>
        public bool IsHashedBlockFormat => (this.Version >> 16) == 3;

        /// <summary>
        /// Gets the header's public custom data, which is unencrypted by definition.
        /// </summary>
        public byte[]? PublicCustomData
        {
            get; init;
        }

        /// <summary>
        /// Gets the header exactly as it appeared in the file, terminator included.
        /// This is the byte range the header hash and the header HMAC cover.
        /// </summary>
        public required byte[] RawBytes
        {
            get; init;
        }

        /// <summary>
        /// Reads an outer header.
        /// </summary>
        /// <param name="data">
        /// The buffer beginning at the file's first byte. It may be longer than the
        /// header.
        /// </param>
        /// <param name="options">The limits the header size and field lengths are checked against.</param>
        /// <param name="consumed">
        /// The number of bytes the header occupied, terminator included. The payload
        /// begins there.
        /// </param>
        /// <returns>The header that was read.</returns>
        /// <exception cref="KdbxFormatException">
        /// The signature is wrong, the version is not KDBX 3 or 4, a field length is
        /// negative or beyond the limit, a field identifier repeats, the terminator is
        /// wrong, a required field is missing, or a KDBX 4 file carries no KDF
        /// parameters.
        /// </exception>
        public static KdbxOuterHeader Read(ReadOnlySpan<byte> data, KdbxReadOptions options, out int consumed)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            if (data.Length < 12 || BinaryPrimitives.ReadUInt32LittleEndian(data) != Signature1 ||
                BinaryPrimitives.ReadUInt32LittleEndian(data[4..]) != Signature2)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX signatures.");
            }

            var version = BinaryPrimitives.ReadUInt32LittleEndian(data[8..]);
            var major = version >> 16;
            if (version is < Version30 or > Version41 || (major != 3 && major != 4))
            {
                throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX version.");
            }

            var lengthWidth = major >= 4 ? 4 : 2;
            var offset = 12;
            byte[]? cipher = null;
            byte[]? seed = null;
            byte[]? iv = null;
            byte[]? kdf = null;
            byte[]? customData = null;
            byte[]? transformSeed = null;
            byte[]? protectedKey = null;
            byte[]? startBytes = null;
            using var allocated = new HeaderBuffers();
            ulong transformRounds = 0;
            uint? innerStreamId = null;
            uint? compression = null;
            var fields = new HashSet<byte>();
            while (true)
            {
                if (offset > data.Length - 1 - lengthWidth || offset > options.MaxHeaderBytes)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated KDBX outer header.");
                }

                var id = data[offset++];
                var length = lengthWidth == 4
                    ? BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4))
                    : BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
                offset += lengthWidth;
                if (length < 0 || length > options.MaxHeaderBytes || offset > data.Length - length)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX outer header field length.");
                }

                var value = data.Slice(offset, length);
                offset += length;
                if (id == 0)
                {
                    if (major >= 4 && !value.SequenceEqual((ReadOnlySpan<byte>)[13, 10, 13, 10]))
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX outer header terminator.");
                    }

                    if (major < 4 && !value.IsEmpty)
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX outer header terminator.");
                    }

                    break;
                }

                if (!fields.Add(id))
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Duplicate KDBX outer header field.");
                }

                switch (id)
                {
                    case 2:
                        cipher = allocated.Copy(value);
                        break;
                    case 3 when value.Length == 4:
                        compression = BinaryPrimitives.ReadUInt32LittleEndian(value);
                        break;
                    case 4:
                        seed = allocated.Copy(value);
                        break;
                    case 5:
                        transformSeed = allocated.Copy(value);
                        break;
                    case 6 when value.Length == 8:
                        transformRounds = BinaryPrimitives.ReadUInt64LittleEndian(value);
                        break;
                    case 7:
                        iv = allocated.Copy(value);
                        break;
                    case 8:
                        protectedKey = allocated.Copy(value);
                        break;
                    case 9:
                        startBytes = allocated.Copy(value);
                        break;
                    case 10 when value.Length == 4:
                        innerStreamId = BinaryPrimitives.ReadUInt32LittleEndian(value);
                        break;
                    case 11:
                        kdf = allocated.Copy(value, track: true);
                        break;
                    case 12:
                        customData = allocated.Copy(value);
                        break;
                }
            }

            if (major >= 4 && kdf is null)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing KDF parameters.");
            }

            if (major < 4 && (transformSeed is null || transformRounds == 0 ||
                protectedKey is null || startBytes is null || innerStreamId is null))
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing KDBX 3 AES-KDF or inner-stream header fields.");
            }

            consumed = offset;
            var result = new KdbxOuterHeader
            {
                Version = version,
                CipherId = cipher ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing outer cipher ID."),
                CompressionFlags = compression ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing compression flags."),
                MasterSeed = seed ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing master seed."),
                EncryptionIv = iv ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Missing encryption IV."),
                KdfParameters = kdf ?? [],
                TransformSeed = transformSeed,
                TransformRounds = transformRounds,
                ProtectedStreamKey = protectedKey,
                StreamStartBytes = startBytes,
                InnerRandomStreamId = innerStreamId,
                PublicCustomData = customData,
                RawBytes = allocated.Copy(data[..offset], track: true),
            };
            allocated.Release();
            return result;
        }

        private sealed class HeaderBuffers : IDisposable
        {
            private readonly List<byte[]> buffers = [];
            private bool released;

            public byte[] Copy(ReadOnlySpan<byte> source, bool track = false)
            {
                var copy = source.ToArray();
                try
                {
                    this.buffers.Add(copy);
                    if (track)
                        KdbxMemoryTestHooks.TrackSensitiveBuffer(copy);
                    return copy;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(copy);
                    throw;
                }
            }

            public void Release() => this.released = true;

            public void Dispose()
            {
                if (this.released)
                    return;
                foreach (var buffer in this.buffers)
                    CryptographicOperations.ZeroMemory(buffer);
            }
        }
    }
}
