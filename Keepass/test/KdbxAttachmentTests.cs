namespace Neotales.KeePass.Tests
{

    public class KdbxAttachmentTests
    {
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
