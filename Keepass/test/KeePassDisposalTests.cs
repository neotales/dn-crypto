namespace Neotales.KeePass.Tests
{

    public sealed class KeePassDisposalTests
    {
        [Fact]
        public void Removing_a_field_disposes_its_protected_value()
        {
            using var entry = new KeePassEntry();
            var value = ProtectedValue.FromText("secret", true);
            entry.Set("Secret", value);

            Assert.True(entry.Remove("Secret"));
            Assert.True(value.IsDisposed);
            Assert.Empty(entry.Fields);
        }

        [Fact]
        public void Copying_an_entry_disposes_old_fields_and_history()
        {
            using var target = new KeePassEntry();
            using var source = new KeePassEntry();
            var currentValue = ProtectedValue.FromText("current", true);
            target.Set("Secret", currentValue);
            var oldSnapshot = target.AddHistorySnapshot();
            var oldHistoryValue = Assert.Single(oldSnapshot.Fields).Value;
            source.Set("Replacement", ProtectedValue.FromText("replacement", true));

            target.CopyFrom(source, new KeePassBinaryPool(), []);

            Assert.True(currentValue.IsDisposed);
            Assert.True(oldHistoryValue.IsDisposed);
        }

        [Fact]
        public void Removing_an_entry_disposes_its_fields_and_history()
        {
            using var group = new KeePassGroup("Root");
            var entry = group.AddEntry("Entry");
            var value = ProtectedValue.FromText("secret", true);
            entry.Set("Secret", value);
            var historyValue = entry.AddHistorySnapshot().Fields
                .Single(field => field.Key == "Secret").Value;

            Assert.True(group.RemoveEntry(entry));
            Assert.True(value.IsDisposed);
            Assert.True(historyValue.IsDisposed);
        }

        [Fact]
        public async Task Disposing_a_loaded_database_disposes_every_recursive_secret()
        {
            await using var file = new MemoryStream();
            using (var source = new KeePassDatabase())
            {
                var child = source.AddGroup("Child");
                var entry = child.AddEntry("Entry");
                entry.Set("Secret", ProtectedValue.FromText("secret", true));
                var historyValue = entry.AddHistorySnapshot().Fields
                .Single(field => field.Key == "Secret").Value;
                source.BinaryPool.Add([1, 2, 3, 4], true);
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
            var values = loaded.FindEntries(entry => true)
                .SelectMany(entry => entry.Fields.Select(field => field.Value)
                    .Concat(entry.History.SelectMany(snapshot =>
                        snapshot.Fields.Select(field => field.Value))))
                .ToArray();
            var records = loaded.BinaryPool.Records.ToArray();
            Assert.NotEmpty(values);
            Assert.NotEmpty(records);

            loaded.Dispose();
            loaded.Dispose();

            Assert.All(values, value => Assert.True(value.IsDisposed));
            Assert.All(records, record => Assert.True(record.IsDisposed));
        }

        [Fact]
        public void Empty_database_disposes_cleanly_and_idempotently()
        {
            var database = new KeePassDatabase();

            database.Dispose();
            database.Dispose();

            Assert.Empty(database.Root.Entries);
            Assert.Empty(database.BinaryPool.Records);
        }
    }
}
