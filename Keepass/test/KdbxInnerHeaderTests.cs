namespace Neotales.KeePass.Tests
{

    public class KdbxInnerHeaderTests
    {
        [Fact]
        public void Inner_header_round_trips_stream_data_and_binary_flags()
        {
            var header = new KdbxInnerHeader(KdbxInnerRandomStreamId.ChaCha20, [1, 2, 3, 4]);
            header.BinaryPool.Add([5, 6], true);
            header.BinaryPool.Add([7], false);

            var encoded = header.Write();
            var decoded = KdbxInnerHeader.Read(encoded, KdbxReadOptions.Default, out var consumed);

            Assert.Equal(encoded.Length, consumed);
            Assert.Equal(KdbxInnerRandomStreamId.ChaCha20, decoded.RandomStreamId);
            Assert.Equal([1, 2, 3, 4], decoded.RandomStreamKey.ToArray());
            Assert.True(decoded.BinaryPool.Records[0].IsProtected);
            var protectedBinary = new byte[decoded.BinaryPool.Records[0].Length];
            decoded.BinaryPool.Records[0].CopyTo(protectedBinary);
            Assert.Equal([5, 6], protectedBinary);
            Assert.Equal(2, decoded.BinaryPool.Records.Count);
        }

        [Fact]
        public void Inner_header_enforces_total_binary_limit()
        {
            var header = new KdbxInnerHeader(KdbxInnerRandomStreamId.ChaCha20, [1, 2, 3, 4]);
            header.BinaryPool.Add([5, 6], false);
            header.BinaryPool.Add([7, 8, 9], false);
            var encoded = header.Write();

            Assert.Throws<KdbxFormatException>(() => KdbxInnerHeader.Read(encoded, new KdbxReadOptions { MaxTotalBinaryBytes = 3 }, out _));
        }

        [Fact]
        public async Task Inner_header_reads_from_a_stream_without_requiring_the_xml()
        {
            var header = new KdbxInnerHeader(KdbxInnerRandomStreamId.ChaCha20, [1, 2, 3, 4]);
            header.BinaryPool.Add([5, 6], true);
            var encoded = header.Write();
            var xml = "<KeePassFile />"u8.ToArray();
            await using var stream = new MemoryStream();
            stream.Write(encoded);
            stream.Write(xml);
            stream.Position = 0;

            var decoded = await KdbxInnerHeader.ReadAsync(stream, KdbxReadOptions.Default, TestContext.Current.CancellationToken);

            Assert.Equal(encoded.Length, stream.Position);
            Assert.Equal([1, 2, 3, 4], decoded.RandomStreamKey.ToArray());
            var protectedBinary = new byte[decoded.BinaryPool.Records[0].Length];
            decoded.BinaryPool.Records[0].CopyTo(protectedBinary);
            Assert.Equal([5, 6], protectedBinary);
        }
    }
}
