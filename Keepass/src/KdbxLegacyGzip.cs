using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;

namespace Neotales.KeePass
{
    /// <summary>Checks the output of a single-member legacy binary gzip stream.</summary>
    internal static class KdbxLegacyGzip
    {
        private static readonly uint[] crcTable = CreateCrcTable();

        /// <summary>Decompresses a bounded legacy binary and checks its gzip trailer.</summary>
        /// <param name="input">The encoded gzip member.</param>
        /// <param name="limit">The maximum decoded byte count.</param>
        /// <param name="cancellationToken">Cancels decompression.</param>
        /// <returns>The decoded bytes.</returns>
        /// <remarks>
        /// The final trailer is treated as belonging to a single member. Concatenated
        /// members are unsupported and generally fail the aggregate CRC or size check;
        /// the BCL does not expose a reliable member boundary to enforce that rule.
        /// CRC and ISIZE check output, not deflate stream termination: a missing
        /// terminator can be accepted if the complete output has already been emitted.
        /// KDBX 3's outer hashed blocks are unkeyed SHA-256 checksums, and its
        /// stream-start check is not keyed authentication of the complete payload.
        /// </remarks>
        internal static async ValueTask<byte[]> DecompressAsync(byte[] input, int limit, CancellationToken cancellationToken)
        {
            ValidateHeader(input);
            using var source = new MemoryStream(input, writable: false);
            using var gzip = new GZipStream(source, CompressionMode.Decompress);
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            var crc = uint.MaxValue;
            try
            {
                while (true)
                {
                    var read = await gzip.ReadAsync(buffer, cancellationToken);
                    if (read == 0)
                        break;
                    if (read > limit - output.Length)
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "A legacy binary exceeds the configured limit.");
                    crc = UpdateCrc(crc, buffer.AsSpan(0, read));
                    await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }

                var trailer = input.AsSpan(input.Length - 8);
                if (~crc != BinaryPrimitives.ReadUInt32LittleEndian(trailer) ||
                    (uint)output.Length != BinaryPrimitives.ReadUInt32LittleEndian(trailer[4..]))
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Legacy binary gzip output failed its checksum or size check.");
                }

                return output.ToArray();
            }
            catch (InvalidDataException)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary compression.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (output.TryGetBuffer(out var segment))
                    CryptographicOperations.ZeroMemory(segment.AsSpan());
            }
        }

        /// <summary>Computes the IEEE CRC-32 of the supplied bytes.</summary>
        /// <param name="data">The bytes to check.</param>
        /// <returns>The CRC-32.</returns>
        internal static uint ComputeCrc32(ReadOnlySpan<byte> data) => ~UpdateCrc(uint.MaxValue, data);

        private static void ValidateHeader(byte[] input)
        {
            // Ten header bytes, at least one deflate byte, and an eight-byte trailer.
            // This admits an incomplete empty terminator when output checks still pass.
            if (input.Length < 19 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 || (input[3] & 0xe0) != 0)
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary gzip header.");
            var trailer = input.Length - 8;
            var flags = input[3];
            var offset = 10;
            if ((flags & 0x04) != 0)
            {
                if (offset + 2 > trailer)
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated legacy binary gzip header.");
                var length = BinaryPrimitives.ReadUInt16LittleEndian(input.AsSpan(offset));
                offset += 2;
                if (length > trailer - offset)
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated legacy binary gzip header.");
                offset += length;
            }

            if ((flags & 0x08) != 0)
                SkipHeaderString(input, trailer, ref offset);
            if ((flags & 0x10) != 0)
                SkipHeaderString(input, trailer, ref offset);
            if ((flags & 0x02) != 0)
            {
                if (offset + 2 > trailer ||
                    (ushort)ComputeCrc32(input.AsSpan(0, offset)) != BinaryPrimitives.ReadUInt16LittleEndian(input.AsSpan(offset)))
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary gzip header checksum.");
                }

                offset += 2;
            }

            if (offset >= trailer)
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Legacy binary gzip body is missing.");
        }

        private static void SkipHeaderString(byte[] input, int trailer, ref int offset)
        {
            while (offset < trailer)
            {
                if (input[offset++] == 0)
                    return;
            }

            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated legacy binary gzip header.");
        }

        private static uint UpdateCrc(uint crc, ReadOnlySpan<byte> data)
        {
            foreach (var value in data)
                crc = (crc >> 8) ^ crcTable[(byte)(crc ^ value)];
            return crc;
        }

        private static uint[] CreateCrcTable()
        {
            var table = new uint[256];
            for (var i = 0; i < table.Length; i++)
            {
                var value = (uint)i;
                for (var bit = 0; bit < 8; bit++)
                    value = (value & 1) != 0 ? 0xedb88320u ^ (value >> 1) : value >> 1;
                table[i] = value;
            }

            return table;
        }
    }
}
