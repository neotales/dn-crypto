using System.Text;

namespace Neotales.KeePass.Tests
{

    public sealed class KeePassProtectedBinaryTests
    {
        [Fact]
        public void Protected_record_keeps_plaintext_out_of_stored_data()
        {
            var plaintext = Encoding.UTF8.GetBytes("protected attachment plaintext");
            using var record = new KeePassBinaryPool().Add(plaintext, true);
            Span<byte> copied = stackalloc byte[plaintext.Length];
            using var clone = record.Clone();

            record.CopyTo(copied);

            Assert.Equal(plaintext, copied.ToArray());
            Assert.Equal(plaintext, ReadClone(clone));
            Assert.True(record.IsProtected);
            Assert.Equal(-1, record.StoredData.AsSpan().IndexOf(plaintext));
            Assert.Equal(-1, clone.StoredData.AsSpan().IndexOf(plaintext));
        }

        [Fact]
        public void Unprotected_record_keeps_plain_storage_behavior()
        {
            byte[] plaintext = [4, 5, 6, 7];
            using var record = new KeePassBinaryPool().Add(plaintext);

            Assert.False(record.IsProtected);
            Assert.Equal(plaintext, record.StoredData);
        }

        [Fact]
        public void Protected_records_can_be_shared_by_attachment_reference()
        {
            using var pool = new KeePassBinaryPool();
            var record = pool.Add("shared"u8, true);
            var entry = new KeePassEntry();
            var first = entry.AddAttachment("first.txt", record);
            var second = entry.AddAttachment("second.txt", record);
            Span<byte> firstBytes = stackalloc byte[6];
            Span<byte> secondBytes = stackalloc byte[6];

            record.CopyTo(firstBytes);
            record.CopyTo(secondBytes);

            Assert.Same(first.Binary, second.Binary);
            Assert.Equal("shared"u8.ToArray(), firstBytes.ToArray());
            Assert.Equal(firstBytes.ToArray(), secondBytes.ToArray());
        }

        [Fact]
        public async Task Protected_attachment_round_trips_and_database_disposal_wipes_it()
        {
            var plaintext = Enumerable.Range(0, 64).Select(value => (byte)value).ToArray();
            await using var file = new MemoryStream();
            using (var source = new KeePassDatabase())
            {
                var record = source.BinaryPool.Add(plaintext, true);
                source.AddEntry("Entry").AddAttachment("data.bin", record);
                await KdbxFile.SaveAsync(
                    source,
                    file,
                    "password".AsMemory(),
                    1,
                    TestContext.Current.CancellationToken);
            }

            file.Position = 0;
            var loaded = await KdbxFile.LoadAsync(
                file,
                "password".AsMemory(),
                TestContext.Current.CancellationToken);
            var loadedRecord = loaded.BinaryPool.Records.Single();
            var actual = new byte[loadedRecord.Length];
            loadedRecord.CopyTo(actual);

            Assert.True(loadedRecord.IsProtected);
            Assert.Equal(plaintext, actual);
            Assert.Equal(-1, loadedRecord.StoredData.AsSpan().IndexOf(plaintext));

            loaded.Dispose();
            Assert.True(loadedRecord.IsDisposed);
        }

        private static byte[] ReadClone(KeePassBinaryRecord clone)
        {
            var result = new byte[clone.Length];
            clone.CopyTo(result);
            return result;
        }
    }
}
