namespace Neotales.KeePass.Tests
{

    public class KdbxAttachmentTests
    {
        [Fact]
        public async Task Pooled_object_attachment_survives_save_and_load()
        {
            using var database = new KeePassDatabase();
            var binary = database.BinaryPool.Add([1, 2, 3]);
            database.Root.AddEntry("Entry").AddAttachment("file.bin", binary);
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(database, stream, "test password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;
            using var loaded = await KdbxFile.LoadAsync(stream, "test password".AsMemory(), TestContext.Current.CancellationToken);
            var attachment = Assert.Single(Assert.Single(loaded.Root.Entries).Attachments);
            var bytes = new byte[attachment.Binary!.Length];
            attachment.Binary.CopyTo(bytes);
            Assert.Equal(new byte[] { 1, 2, 3 }, bytes);
        }

        [Fact]
        public async Task Pooled_object_attachment_on_history_survives_save_and_load()
        {
            using var database = new KeePassDatabase();
            var binary = database.BinaryPool.Add([4, 5, 6], true);
            var entry = database.Root.AddEntry("Entry");
            entry.AddHistorySnapshot().AddAttachment("history.bin", binary);
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(database, stream, "test password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;
            using var loaded = await KdbxFile.LoadAsync(stream, "test password".AsMemory(), TestContext.Current.CancellationToken);
            var history = Assert.Single(Assert.Single(loaded.Root.Entries).History);
            var attachment = Assert.Single(history.Attachments);
            var bytes = new byte[attachment.Binary!.Length];
            attachment.Binary.CopyTo(bytes);
            Assert.Equal(new byte[] { 4, 5, 6 }, bytes);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task Attachment_outside_destination_pool_fails_before_writing(bool history)
        {
            using var database = new KeePassDatabase();
            using var other = new KeePassDatabase();
            var entry = database.Root.AddEntry("Entry");
            if (history)
                entry = entry.AddHistorySnapshot();
            entry.AddAttachment("foreign.bin", other.BinaryPool.Add([1, 2, 3]));
            await using var stream = new MemoryStream();
            await Assert.ThrowsAsync<KdbxFormatException>(() =>
                KdbxFile.SaveAsync(database, stream, "test password".AsMemory(), 10, TestContext.Current.CancellationToken));
            Assert.Equal(0, stream.Length);
        }

        [Fact]
        public async Task Invalid_pool_index_fails_before_writing()
        {
            using var database = new KeePassDatabase();
            database.Root.AddEntry("Entry").AddAttachmentReference("missing.bin", 0);
            await using var stream = new MemoryStream();
            await Assert.ThrowsAsync<KdbxFormatException>(() =>
                KdbxFile.SaveAsync(database, stream, "test password".AsMemory(), 10, TestContext.Current.CancellationToken));
            Assert.Equal(0, stream.Length);
        }

        [Fact]
        public void Attachment_references_resolve_to_shared_binary_pool_records()
        {
            var database = new KeePassDatabase();
            var binary = database.BinaryPool.Add([1, 2, 3], true);
            var entry = database.Root.AddEntry("Entry");
            entry.AddAttachmentReference("first", 0);
            entry.AddAttachmentReference("second", 0);

            KdbxXmlTreeCodec.ResolveAttachmentReferences(database);

            Assert.Same(binary, entry.Attachments[0].Binary);
            Assert.Same(binary, entry.Attachments[1].Binary);
        }

        [Fact]
        public void Attachment_references_outside_the_pool_are_rejected()
        {
            var database = new KeePassDatabase();
            database.Root.AddEntry("Entry").AddAttachmentReference("missing", 0);

            Assert.Throws<KdbxFormatException>(() => KdbxXmlTreeCodec.ResolveAttachmentReferences(database));
        }
    }
}
