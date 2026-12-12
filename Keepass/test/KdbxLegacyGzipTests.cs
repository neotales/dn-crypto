using System.Buffers.Binary;
using System.IO.Compression;

namespace Neotales.KeePass.Tests
{
    public class KdbxLegacyGzipTests
    {
        [Fact]
        public void Crc32_matches_ieee_check_vector()
        {
            Assert.Equal(0xcbf43926u, KdbxLegacyGzip.ComputeCrc32("123456789"u8));
        }

        [Fact]
        public async Task Single_member_with_optional_fields_and_header_crc_is_decoded()
        {
            var payload = "sample data"u8.ToArray();
            var member = WithOptionalHeader(Compress(payload));
            var decoded = await KdbxLegacyGzip.DecompressAsync(member, 100, TestContext.Current.CancellationToken);
            Assert.Equal(payload, decoded);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        [InlineData(8)]
        public async Task Truncated_trailer_is_rejected(int removed)
        {
            var member = Compress("payload with nonempty content"u8.ToArray());
            await AssertMalformedAsync(member[..^removed]);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        public async Task Damaged_header_or_trailer_is_rejected(int which)
        {
            var member = Compress("payload with nonempty content"u8.ToArray());
            switch (which)
            {
                case 0:
                    member[0] ^= 1;
                    break;
                case 1:
                    member[2] = 0;
                    break;
                case 2:
                    member[3] |= 0x20;
                    break;
                case 3:
                    member[^8] ^= 1;
                    break;
                case 4:
                    member[^4] ^= 1;
                    break;
            }

            await AssertMalformedAsync(member);
        }

        [Fact]
        public async Task Header_crc_mismatch_is_rejected()
        {
            var member = WithOptionalHeader(Compress("sample data"u8.ToArray()));
            member[18] ^= 1;
            await AssertMalformedAsync(member);
        }

        [Fact]
        public async Task Truncated_deflate_that_changes_output_is_rejected()
        {
            var member = Compress(Enumerable.Range(0, 512).Select(static i => (byte)i).ToArray());
            var truncated = member[..15].Concat(member[^8..]).ToArray();
            await AssertMalformedAsync(truncated);
        }

        [Fact]
        public async Task Incomplete_empty_terminator_is_accepted_when_output_checks_match()
        {
            // GZipStream does not expose deflate termination; the output is complete.
            var member = Compress([]);
            var truncated = member[..^9].Concat(member[^8..]).ToArray();
            Assert.Empty(await KdbxLegacyGzip.DecompressAsync(truncated, 0, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Incomplete_flushed_terminator_is_accepted_when_output_checks_match()
        {
            // The full plaintext was emitted by the sync flush before the removed terminator.
            var payload = Enumerable.Range(0, 14).Select(static i => (byte)((37 * i + 11) & 255)).ToArray();
            var member = Compress(payload, flush: true);
            var truncated = member[..^10].Concat(member[^8..]).ToArray();
            Assert.Equal(payload, await KdbxLegacyGzip.DecompressAsync(truncated, 100, TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Two_nonempty_members_are_rejected_by_output_checksum()
        {
            var first = Compress("first"u8.ToArray());
            var second = Compress("second"u8.ToArray());
            await AssertMalformedAsync(first.Concat(second).ToArray());
        }

        [Fact]
        public async Task Output_over_limit_is_rejected()
        {
            var member = Compress(new byte[1000]);
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(async () =>
                await KdbxLegacyGzip.DecompressAsync(member, 999, TestContext.Current.CancellationToken));
            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        private static async Task AssertMalformedAsync(byte[] input)
        {
            var exception = await Assert.ThrowsAsync<KdbxFormatException>(async () =>
                await KdbxLegacyGzip.DecompressAsync(input, 4096, TestContext.Current.CancellationToken));
            Assert.Equal(KdbxFailureKind.Malformed, exception.Kind);
        }

        private static byte[] Compress(byte[] data, bool flush = false)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.Optimal, true))
            {
                gzip.Write(data);
                if (flush)
                    gzip.Flush();
            }

            return output.ToArray();
        }

        private static byte[] WithOptionalHeader(byte[] input)
        {
            var header = input[..10].ToList();
            header[3] = 0x1f; // FTEXT, FHCRC, FEXTRA, FNAME and FCOMMENT.
            header.AddRange([2, 0, 0x12, 0x34, (byte)'n', 0, (byte)'c', 0]);
            var crc = (ushort)KdbxLegacyGzip.ComputeCrc32(header.ToArray());
            Span<byte> checksum = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(checksum, crc);
            header.AddRange(checksum.ToArray());
            header.AddRange(input[10..]);
            return [.. header];
        }
    }
}
