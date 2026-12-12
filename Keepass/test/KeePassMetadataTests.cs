namespace Neotales.KeePass.Tests
{

    public class KeePassMetadataTests
    {
        [Fact]
        public void Metadata_preserves_icons_custom_data_and_legacy_binaries()
        {
            var meta = new KeePassMeta();
            var iconId = KdbxUuid.ParseBase64("AQIDBAUGBwgJCgsMDQ4PEA==");
            var changed = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

            meta.CustomData.Set("first", "one", changed);
            meta.CustomData.Set("second", "two");
            meta.CustomData.Set("first", "updated", changed.AddSeconds(1));
            var icon = meta.AddCustomIcon(iconId, [1, 2, 3], "fixture", changed);
            meta.AddLegacyBinary([4, 5]);

            Assert.Equal(["first", "second"], meta.CustomData.Items.Select(item => item.Key));
            Assert.True(meta.CustomData.TryGetValue("first", out var value));
            Assert.Equal("updated", value);
            Assert.Equal(iconId, icon.Id);
            Assert.Equal([1, 2, 3], icon.Data.ToArray());
            Assert.Equal([4, 5], meta.LegacyBinaries[0].ToArray());
        }

        [Fact]
        public void Database_tracks_deleted_objects_and_lossless_save_blockers()
        {
            var database = new KeePassDatabase();
            var id = KdbxUuid.ParseBase64("EBESExQVFhcYGRobHB0eHw==");
            var deletionTime = DateTimeOffset.UtcNow;

            database.AddDeletedObject(id, deletionTime);
            database.FormatState.RequireLosslessPreservation("Unknown plugin data");
            database.FormatState.RequireLosslessPreservation("Unknown plugin data");

            var deleted = Assert.Single(database.DeletedObjects);
            Assert.Equal(id, deleted.Id);
            Assert.Equal(deletionTime, deleted.DeletionTime);
            Assert.False(database.FormatState.CanSaveLosslessly);
            Assert.Single(database.FormatState.SaveBlockers);
        }

        [Fact]
        public void Memory_protection_and_all_time_fields_are_representable()
        {
            var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var times = new KeePassTimes
            {
                CreationTime = time,
                LastModificationTime = time,
                LastAccessTime = time,
                ExpiryTime = time,
                Expires = true,
                UsageCount = 42,
                LocationChanged = time,
            };
            var protection = new KeePassMemoryProtection { ProtectUrl = true, ProtectNotes = true };

            Assert.True(times.Expires);
            Assert.Equal(42UL, times.UsageCount);
            Assert.True(protection.ProtectPassword);
            Assert.True(protection.ProtectUrl);
            Assert.True(protection.ProtectNotes);
        }
    }
}
