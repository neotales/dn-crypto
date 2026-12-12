namespace Neotales.KeePass.Tests
{

    public class KeePassDocumentModelTests
    {
        [Fact]
        public void Group_supports_collection_initialization_and_direct_child_counts()
        {
            var entry = new KeePassEntry { Title = "Entry" };
            var child = new KeePassGroup("Child");
            var group = new KeePassGroup("Root")
            {
                entry,
                child,
            };

            Assert.Equal(1, group.EntryCount);
            Assert.Equal(1, group.GroupCount);
            Assert.Equal([entry, child], group);
        }

        [Fact]
        public void Entry_fields_and_auto_type_preserve_insertion_order()
        {
            var entry = new KeePassEntry();
            entry.Set("Custom", "value");
            entry.Title = "Example";
            entry.Set("Custom", "updated");
            entry.AutoType.AddAssociation("Browser", "{USERNAME}{TAB}{PASSWORD}");
            entry.AutoType.AddAssociation("Terminal", "{PASSWORD}");

            Assert.Equal(["Custom", "Title"], entry.Fields.Select(field => field.Key));
            Assert.Equal("updated", entry.Get("Custom"));
            Assert.Equal(["Browser", "Terminal"], entry.AutoType.Associations.Select(item => item.Window));
        }

        [Fact]
        public void History_snapshots_retain_the_parent_uuid()
        {
            var entry = new KeePassEntry { Title = "Current" };
            var snapshot = entry.AddHistorySnapshot();

            Assert.Equal(entry.Id, snapshot.Id);
            Assert.Equal("Current", snapshot.Title);
            Assert.Same(snapshot, Assert.Single(entry.History));
            Assert.Throws<ArgumentException>(() => entry.AddHistorySnapshot(new KeePassEntry()));
        }

        [Fact]
        public void Groups_retain_schema_state_and_recursive_lookup()
        {
            var database = new KeePassDatabase();
            var group = database.AddGroup("Personal");
            group.Notes = "Private";
            group.Tags.Add("personal");
            group.EnableSearching = null;
            var entry = group.AddEntry("Email");
            entry.Tags.Add("mail");

            Assert.Equal("Private", database.FindGroup(group.Id)!.Notes);
            Assert.Same(entry, database.FindEntry(entry.Id));
            Assert.Equal(["personal"], group.Tags);
            Assert.Equal(["mail"], entry.Tags);
        }

        [Fact]
        public void Path_lookups_are_root_relative_and_case_insensitive_by_default()
        {
            var database = new KeePassDatabase("Database");
            var personal = database.AddGroup("Personal");
            var email = personal.AddGroup("Email");
            var entry = email.AddEntry("Account");

            Assert.Same(database.Root, database.FindGroupByPath(string.Empty));
            Assert.Same(email, database.FindGroupByPath("personal/email"));
            Assert.Same(email, database.FindGroupByPath("database/personal/email"));
            Assert.Same(entry, database.FindEntryByPath("PERSONAL/EMAIL/account"));
        }

        [Fact]
        public void Path_lookups_support_custom_delimiters_and_case_comparison()
        {
            var database = new KeePassDatabase();
            var group = database.AddGroup("Personal");
            var entry = group.AddEntry("Account");
            var options = new KeePassPathOptions
            {
                Delimiter = ':',
                Comparison = StringComparison.Ordinal,
            };

            Assert.Same(entry, database.FindEntryByPath("Personal:Account", options));
            Assert.Null(database.FindEntryByPath("personal:account", options));
        }

        [Fact]
        public void Path_lookups_reject_ambiguous_paths_and_names()
        {
            var database = new KeePassDatabase();
            var validGroup = database.AddGroup("Valid");
            database.AddGroup("Invalid/Name");
            validGroup.AddEntry("Invalid/Name");

            Assert.Throws<ArgumentException>(() => database.FindGroupByPath("Personal//Email"));
            Assert.Throws<ArgumentException>(() => database.FindGroupByPath("/Personal"));
            Assert.Throws<ArgumentException>(() => database.FindGroupByPath("Personal/"));
            Assert.Throws<ArgumentException>(() => database.FindGroupByPath("Invalid/Name"));
            Assert.Throws<ArgumentException>(() => database.FindEntryByPath("Valid/Other"));
        }

        [Fact]
        public void Entry_path_prefix_lookup_is_lazy_and_includes_descendant_entries()
        {
            var database = new KeePassDatabase();
            var group = database.AddGroup("Personal");
            var entries = database.FindEntriesByPathPrefix("Personal");
            var directEntry = group.AddEntry("Direct");
            var nestedEntry = group.AddGroup("Email").AddEntry("Nested");

            Assert.Equal([directEntry, nestedEntry], entries);
            Assert.Equal([directEntry, nestedEntry], database.FindEntriesByPathPrefix(string.Empty));
        }
    }
}
