namespace Neotales.KeePass.Tests
{
    public class KdbxXmlDepthTests
    {
        [Theory]
        [InlineData(250, false)]
        [InlineData(257, true)]
        public async Task Group_depth_is_checked_on_public_load(int count, bool rejected)
        {
            using var database = new KeePassDatabase();
            var group = database.Root;
            for (var i = 0; i < count; i++)
                group = group.AddGroup("nested");
            await using var stream = new MemoryStream();
            var token = TestContext.Current.CancellationToken;
            await KdbxFile.SaveAsync(database, stream, "synthetic password".AsMemory(), 1, token);
            stream.Position = 0;
            if (rejected)
            {
                var error = await Assert.ThrowsAsync<KdbxFormatException>(() => KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), token));
                Assert.Equal(KdbxFailureKind.ResourceLimit, error.Kind);
                stream.Position = 0;
                using var raised = await KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), new KdbxReadOptions { MaxXmlDepth = 300 }, token);
                Assert.NotNull(raised.Root);
            }
            else
            {
                using var loaded = await KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), token);
                Assert.NotNull(loaded.Root);
                stream.Position = 0;
                var error = await Assert.ThrowsAsync<KdbxFormatException>(() => KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), new KdbxReadOptions { MaxXmlDepth = 16 }, token));
                Assert.Equal(KdbxFailureKind.ResourceLimit, error.Kind);
            }
        }

        [Fact]
        public async Task Nested_history_is_checked_on_public_load()
        {
            using var database = new KeePassDatabase();
            var entry = database.AddEntry("nested");
            for (var i = 0; i < 130; i++)
                entry = entry.AddHistorySnapshot();
            await using var stream = new MemoryStream();
            var token = TestContext.Current.CancellationToken;
            await KdbxFile.SaveAsync(database, stream, "synthetic password".AsMemory(), 1, token);
            stream.Position = 0;
            var error = await Assert.ThrowsAsync<KdbxFormatException>(() => KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), token));
            Assert.Equal(KdbxFailureKind.ResourceLimit, error.Kind);
        }

        [Fact]
        public void Nonpositive_depth_limit_is_invalid()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new KdbxReadOptions { MaxXmlDepth = 0 }.Validate());
        }
    }
}
