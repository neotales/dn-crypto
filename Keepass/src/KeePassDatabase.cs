using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// A loaded or newly built KeePass database: its groups, its entries, its binary
    /// pool, and what a write has to reproduce.
    /// </summary>
    /// <remarks>
    /// A database is disposable, and disposing it is not optional tidiness. It
    /// disposes the binary pool and every field, entry and history snapshot beneath
    /// the root, which is what wipes the buffers holding the secrets.
    /// <c>using</c> around a load is the intended pattern.
    /// </remarks>
    public sealed class KeePassDatabase : IDisposable
    {
        private readonly List<KeePassDeletedObject> deletedObjects = [];
        private bool disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassDatabase"/> class.
        /// </summary>
        /// <param name="rootName">
        /// The root group's name. The default is <c>Root</c>, which is what KeePass
        /// writes. A path may name the root group or omit it; both resolve.
        /// </param>
        public KeePassDatabase(string rootName = "Root")
        {
            this.Root = new KeePassGroup(rootName);
        }

        /// <summary>
        /// Gets the root group. Every group and entry in a database is beneath it.
        /// </summary>
        public KeePassGroup Root
        {
            get;
        }

        /// <summary>
        /// Gets the database's settings.
        /// </summary>
        public KeePassMeta Meta { get; internal set; } = new();

        /// <summary>
        /// Gets the header's public custom data, which is unencrypted in the file by
        /// definition and must not hold a secret.
        /// </summary>
        public KeePassCustomData PublicCustomData { get; } = new();

        /// <summary>
        /// Gets what this database remembers about itself that the document model does
        /// not carry, and whether it can be written back without losing anything.
        /// </summary>
        public KeePassFormatState FormatState { get; } = new();

        /// <summary>Gets the normalized path last loaded or saved to, or null for a stream or new database.</summary>
        public string? SourcePath
        {
            get; internal set;
        }

        /// <summary>
        /// Gets the write options that would reproduce this database's protection, or
        /// <see langword="null"/> for a database that was not read from a file.
        /// </summary>
        /// <remarks>
        /// Saves without explicit options use these settings. Disposing the database
        /// clears their retained Argon2 secret and associated-data buffers.
        /// </remarks>
        public KdbxWriteOptions? SourceWriteOptions
        {
            get; internal set;
        }

        /// <summary>
        /// Gets the pool of protected binaries this database's entries refer to.
        /// Disposing the database disposes the pool.
        /// </summary>
        public KeePassBinaryPool BinaryPool { get; } = new();

        /// <summary>
        /// Gets the objects the document lists as deleted, so that a synchronised
        /// copy can remove them too.
        /// </summary>
        public IReadOnlyList<KeePassDeletedObject> DeletedObjects => this.deletedObjects;

        /// <summary>
        /// Adds a group to the root.
        /// </summary>
        /// <param name="name">The group's name, which may not be null, empty or whitespace.</param>
        /// <returns>The group that was added.</returns>
        public KeePassGroup AddGroup(string name)
        {
            return this.Root.AddGroup(name);
        }

        /// <summary>
        /// Adds an entry to the root.
        /// </summary>
        /// <param name="title">The entry's title.</param>
        /// <returns>The entry that was added.</returns>
        public KeePassEntry AddEntry(string title)
        {
            return this.Root.AddEntry(title);
        }

        /// <summary>
        /// Finds a group by identifier, anywhere in the tree.
        /// </summary>
        /// <param name="id">The identifier to look for.</param>
        /// <returns>The group, or <see langword="null"/> if there is none.</returns>
        public KeePassGroup? FindGroup(KdbxUuid id)
        {
            return this.Root.FindGroup(id);
        }

        /// <summary>
        /// Finds the first group a predicate accepts, including the root.
        /// </summary>
        /// <param name="predicate">The test to apply to each group, root first.</param>
        /// <returns>The first matching group, or <see langword="null"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public KeePassGroup? FindGroup(Func<KeePassGroup, bool> predicate)
        {
            return this.Root.FindGroup(predicate);
        }

        /// <summary>
        /// Returns every group a predicate accepts, including the root.
        /// </summary>
        /// <param name="predicate">The test to apply to each group.</param>
        /// <returns>The matching groups, in depth-first order.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public IEnumerable<KeePassGroup> FindGroups(Func<KeePassGroup, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(predicate);
            return this.Root.FindGroups(predicate);
        }

        /// <summary>
        /// Finds an entry by identifier, anywhere in the tree.
        /// </summary>
        /// <param name="id">The identifier to look for.</param>
        /// <returns>The entry, or <see langword="null"/> if there is none.</returns>
        public KeePassEntry? FindEntry(KdbxUuid id)
        {
            return this.Root.FindEntry(id);
        }

        /// <summary>
        /// Finds the first entry a predicate accepts, anywhere in the tree.
        /// </summary>
        /// <param name="predicate">The test to apply to each entry.</param>
        /// <returns>The first matching entry, or <see langword="null"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public KeePassEntry? FindEntry(Func<KeePassEntry, bool> predicate)
        {
            return this.Root.FindEntry(predicate);
        }

        /// <summary>
        /// Returns every entry a predicate accepts, anywhere in the tree.
        /// </summary>
        /// <param name="predicate">The test to apply to each entry.</param>
        /// <returns>The matching entries, in depth-first order.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public IEnumerable<KeePassEntry> FindEntries(Func<KeePassEntry, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(predicate);
            return this.Root.FindEntries(predicate);
        }

        /// <summary>
        /// Finds a group by path.
        /// </summary>
        /// <param name="path">
        /// Group segments separated by the delimiter. The root group's own name may
        /// be included or omitted, and no segment may be empty.
        /// </param>
        /// <param name="options">The path rules, or <see langword="null"/> for <see cref="KeePassPathOptions.Default"/>.</param>
        /// <returns>The group, or <see langword="null"/> if there is none.</returns>
        /// <exception cref="ArgumentException"><paramref name="path"/> contains an empty segment.</exception>
        public KeePassGroup? FindGroupByPath(string path, KeePassPathOptions? options = null)
        {
            var effectiveOptions = GetPathOptions(options);
            var segments = ParsePath(path, effectiveOptions);
            var group = this.Root;
            var startIndex = IsRootSegment(segments, group, effectiveOptions) ? 1 : 0;

            for (var index = startIndex; index < segments.Length; index++)
            {
                group = FindChildGroup(group, segments[index], effectiveOptions);
                if (group is null)
                {
                    return null;
                }
            }

            return group;
        }

        /// <summary>
        /// Finds an entry by path, where the last segment is the entry's title.
        /// </summary>
        /// <param name="path">
        /// Group segments followed by the entry title, separated by the delimiter. The
        /// root group's own name may be included or omitted.
        /// </param>
        /// <param name="options">The path rules, or <see langword="null"/> for <see cref="KeePassPathOptions.Default"/>.</param>
        /// <returns>The entry, or <see langword="null"/> if there is none.</returns>
        /// <exception cref="ArgumentException">
        /// <paramref name="path"/> contains an empty segment, or names only groups.
        /// </exception>
        public KeePassEntry? FindEntryByPath(string path, KeePassPathOptions? options = null)
        {
            var effectiveOptions = GetPathOptions(options);
            var segments = ParsePath(path, effectiveOptions);
            if (segments.Length == 0)
            {
                throw new ArgumentException("An entry path must include an entry name.", nameof(path));
            }

            var group = this.Root;
            var startIndex = IsRootSegment(segments, group, effectiveOptions) ? 1 : 0;
            if (startIndex == segments.Length)
            {
                throw new ArgumentException("An entry path must include an entry name.", nameof(path));
            }

            for (var index = startIndex; index < segments.Length - 1; index++)
            {
                group = FindChildGroup(group, segments[index], effectiveOptions);
                if (group is null)
                {
                    return null;
                }
            }

            foreach (var entry in group.Entries)
            {
                ValidatePathName(entry.Title, effectiveOptions);
                if (string.Equals(entry.Title, segments[^1], effectiveOptions.Comparison))
                {
                    return entry;
                }
            }

            return null;
        }

        /// <summary>
        /// Returns every entry beneath a group path.
        /// </summary>
        /// <param name="path">The group's path.</param>
        /// <param name="options">The path rules, or <see langword="null"/> for <see cref="KeePassPathOptions.Default"/>.</param>
        /// <returns>
        /// The entries beneath that group, at any depth, or nothing if the group does
        /// not exist. A path that does not resolve is not an error: the common use is
        /// "give me everything under here if here exists".
        /// </returns>
        /// <exception cref="ArgumentException"><paramref name="path"/> contains an empty segment.</exception>
        public IEnumerable<KeePassEntry> FindEntriesByPathPrefix(string path, KeePassPathOptions? options = null)
        {
            return this.FindEntriesByPathPrefixIterator(path, options);
        }

        /// <summary>
        /// Visits every group and entry in the tree, in depth-first order.
        /// </summary>
        /// <param name="onGroup">Called for each group, the root first, or <see langword="null"/> to skip groups.</param>
        /// <param name="onEntry">Called for each entry, or <see langword="null"/> to skip entries.</param>
        public void Walk(Action<KeePassGroup>? onGroup = null, Action<KeePassEntry>? onEntry = null)
        {
            this.Root.Walk(onGroup, onEntry);
        }

        /// <summary>
        /// Merges another database into this one, matching groups and entries by
        /// identifier.
        /// </summary>
        /// <param name="source">The database to merge from. It is not modified.</param>
        /// <param name="strategy">What to do when both sides hold the same object.</param>
        /// <exception cref="ArgumentNullException"><paramref name="source"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="strategy"/> is not a defined value.</exception>
        public void MergeFrom(
            KeePassDatabase source,
            KeePassMergeStrategy strategy = KeePassMergeStrategy.NewestModification)
        {
            ArgumentNullException.ThrowIfNull(source);
            if (!Enum.IsDefined(strategy))
            {
                throw new ArgumentOutOfRangeException(nameof(strategy));
            }

            var binaryReferences = new Dictionary<KeePassBinaryRecord, int>();
            if (this.Root.Id == source.Root.Id && KeePassGroup.ShouldReplace(this.Root, source.Root, strategy))
            {
                this.Root.CopyFrom(source.Root);
            }

            this.Root.MergeFrom(source.Root, this.Root, this.Root, this.BinaryPool, binaryReferences, strategy);
        }

        /// <summary>
        /// Records an object the document should be understood to have deleted.
        /// </summary>
        /// <param name="id">The identifier of the deleted object.</param>
        /// <param name="deletionTime">When it was deleted.</param>
        public void AddDeletedObject(KdbxUuid id, DateTimeOffset deletionTime)
        {
            this.deletedObjects.Add(new KeePassDeletedObject(id, deletionTime));
        }

        /// <summary>
        /// Disposes the root group, and through it every entry, field and history
        /// snapshot, and the binary pool. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            this.Root.Dispose();
            this.BinaryPool.Dispose();
            this.SourcePath = null;
            if (this.SourceWriteOptions is not null)
            {
                this.SourceWriteOptions.SecretKey = null;
                this.SourceWriteOptions.AssociatedData = null;
            }

            this.disposed = true;
        }

        private static KeePassPathOptions GetPathOptions(KeePassPathOptions? options)
        {
            var effectiveOptions = options ?? KeePassPathOptions.Default;
            effectiveOptions.Validate();
            return effectiveOptions;
        }

        private static string[] ParsePath(string path, KeePassPathOptions options)
        {
            ArgumentNullException.ThrowIfNull(path);
            if (path.Length == 0)
            {
                return [];
            }

            var segments = path.Split(options.Delimiter);
            if (segments.Any(string.IsNullOrEmpty))
            {
                throw new ArgumentException("A path cannot contain empty segments.", nameof(path));
            }

            return segments;
        }

        private static bool IsRootSegment(string[] segments, KeePassGroup root, KeePassPathOptions options)
        {
            return segments.Length > 0 &&
                string.Equals(segments[0], root.Name, options.Comparison);
        }

        private static KeePassGroup? FindChildGroup(KeePassGroup parent, string name, KeePassPathOptions options)
        {
            foreach (var group in parent.Groups)
            {
                ValidatePathName(group.Name, options);
                if (string.Equals(group.Name, name, options.Comparison))
                {
                    return group;
                }
            }

            return null;
        }

        private static void ValidatePathName(string name, KeePassPathOptions options)
        {
            if (string.IsNullOrEmpty(name) || name.Contains(options.Delimiter))
            {
                throw new ArgumentException("A group or entry name cannot be empty or contain the path delimiter.", nameof(name));
            }
        }

        private IEnumerable<KeePassEntry> FindEntriesByPathPrefixIterator(string path, KeePassPathOptions? options)
        {
            var group = this.FindGroupByPath(path, options);
            if (group is null)
            {
                yield break;
            }

            foreach (var entry in group.FindEntries(entry => true))
            {
                var effectiveOptions = options ?? KeePassPathOptions.Default;
                ValidatePathName(entry.Title, effectiveOptions);
                yield return entry;
            }
        }
    }

    /// <summary>
    /// What a merge does when both databases hold the same group or entry.
    /// </summary>
    public enum KeePassMergeStrategy
    {
        /// <summary>
        /// Keep what the target already has, whatever its timestamps say.
        /// </summary>
        KeepTarget,

        /// <summary>
        /// Take the source's version of anything both sides hold.
        /// </summary>
        PreferSource,

        /// <summary>
        /// Take whichever version was modified more recently. The default, and the
        /// only strategy that reads a KDBX modification time rather than ignoring it.
        /// </summary>
        NewestModification,
    }

    /// <summary>
    /// A group: a named container of groups and entries, with the settings a client
    /// shows for it.
    /// </summary>
    /// <remarks>
    /// Enumerating a group yields its entries and then its child groups, which is the
    /// order a KDBX document stores them in. A group is disposable and disposing it
    /// disposes everything beneath it.
    /// </remarks>
    public sealed class KeePassGroup : IEnumerable<object>, IDisposable
    {
        private readonly List<KeePassGroup> groups = [];
        private readonly List<KeePassEntry> entries = [];
        private readonly List<string> tags = [];
        private bool disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassGroup"/> class.
        /// </summary>
        /// <param name="name">The group's name, which may not be null, empty or whitespace.</param>
        public KeePassGroup(string name)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            this.Name = name;
        }

        /// <summary>
        /// Gets the identifier this group is matched by when two databases are
        /// merged, and sets it inside this assembly when a document is read. The
        /// default is a fresh random identifier.
        /// </summary>
        public KdbxUuid Id { get; internal set; } = KdbxUuid.NewRandom();

        /// <summary>
        /// Gets or sets the group's name.
        /// </summary>
        public string Name
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the group's notes. The default is empty.
        /// </summary>
        public string Notes { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the index of a KeePass built-in icon. The default, 48, is the
        /// folder icon.
        /// </summary>
        public int IconId { get; set; } = 48;

        /// <summary>
        /// Gets or sets the identifier of a custom icon this group shows. The default
        /// is <see cref="KdbxUuid.Zero"/>, which means the built-in icon.
        /// </summary>
        public KdbxUuid CustomIconId { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets the group's timestamps.
        /// </summary>
        public KeePassTimes Times { get; } = new();

        /// <summary>
        /// Gets or sets a value indicating whether a client shows the group expanded.
        /// The default is <see langword="true"/>.
        /// </summary>
        public bool IsExpanded { get; set; } = true;

        /// <summary>
        /// Gets or sets the auto-type sequence a client uses for this group when no
        /// association matches. The default is empty.
        /// </summary>
        public string DefaultAutoTypeSequence { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets a value indicating whether auto-type is enabled for this
        /// group, or <see langword="null"/> to inherit from the parent.
        /// </summary>
        public bool? EnableAutoType
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether a client may search this group, or
        /// <see langword="null"/> to inherit from the parent.
        /// </summary>
        public bool? EnableSearching
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the identifier of the entry a client had selected. The
        /// default is <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid LastTopVisibleEntryId { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets the identifier of the group this one was in before it moved,
        /// which is how a client recognises a move. The default is
        /// <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid PreviousParentGroupId { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets the group's custom data.
        /// </summary>
        public KeePassCustomData CustomData { get; } = new();

        /// <summary>
        /// Gets the child groups, in document order.
        /// </summary>
        public IReadOnlyList<KeePassGroup> Groups => this.groups;

        /// <summary>
        /// Gets the entries, in document order.
        /// </summary>
        public IReadOnlyList<KeePassEntry> Entries => this.entries;

        /// <summary>
        /// Gets the group's tags, which may be edited in place.
        /// </summary>
        public IList<string> Tags => this.tags;

        /// <summary>
        /// Gets how many child groups this group has.
        /// </summary>
        public int GroupCount => this.groups.Count;

        /// <summary>
        /// Gets how many entries this group has.
        /// </summary>
        public int EntryCount => this.entries.Count;

        /// <summary>
        /// Adds a child group.
        /// </summary>
        /// <param name="name">The group's name.</param>
        /// <returns>The group that was added.</returns>
        public KeePassGroup AddGroup(string name)
        {
            var group = new KeePassGroup(name);
            this.groups.Add(group);
            return group;
        }

        /// <summary>
        /// Adds an entry.
        /// </summary>
        /// <param name="title">The entry's title.</param>
        /// <returns>The entry that was added.</returns>
        public KeePassEntry AddEntry(string title)
        {
            var entry = new KeePassEntry { Title = title };
            this.entries.Add(entry);
            return entry;
        }

        /// <summary>
        /// Removes an entry from this group and disposes it.
        /// </summary>
        /// <param name="entry">The entry to remove.</param>
        /// <returns>
        /// <see langword="true"/> if it was in this group;
        /// <see langword="false"/> if it was not, in which case nothing is disposed.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="entry"/> is <see langword="null"/>.</exception>
        public bool RemoveEntry(KeePassEntry entry)
        {
            ArgumentNullException.ThrowIfNull(entry);
            if (!this.Remove(entry))
            {
                return false;
            }

            entry.Dispose();
            return true;
        }

        /// <summary>
        /// Finds a descendant group by identifier.
        /// </summary>
        /// <param name="id">The identifier to look for.</param>
        /// <returns>The group, or <see langword="null"/>.</returns>
        public KeePassGroup? FindGroup(KdbxUuid id)
        {
            return this.FindGroup(group => group.Id == id);
        }

        /// <summary>
        /// Finds this group or a descendant the predicate accepts.
        /// </summary>
        /// <param name="predicate">The test to apply to each group, this one first.</param>
        /// <returns>The first match, or <see langword="null"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public KeePassGroup? FindGroup(Func<KeePassGroup, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(predicate);
            if (predicate(this))
            {
                return this;
            }

            foreach (var group in this.groups)
            {
                var result = group.FindGroup(predicate);
                if (result is not null)
                {
                    return result;
                }
            }

            return null;
        }

        /// <summary>
        /// Finds a descendant entry by identifier.
        /// </summary>
        /// <param name="id">The identifier to look for.</param>
        /// <returns>The entry, or <see langword="null"/>.</returns>
        public KeePassEntry? FindEntry(KdbxUuid id)
        {
            return this.FindEntry(entry => entry.Id == id);
        }

        /// <summary>
        /// Finds a descendant entry the predicate accepts.
        /// </summary>
        /// <param name="predicate">The test to apply to each entry.</param>
        /// <returns>The first match, or <see langword="null"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="predicate"/> is <see langword="null"/>.</exception>
        public KeePassEntry? FindEntry(Func<KeePassEntry, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(predicate);
            foreach (var entry in this.entries)
            {
                if (predicate(entry))
                {
                    return entry;
                }
            }

            foreach (var group in this.groups)
            {
                var result = group.FindEntry(predicate);
                if (result is not null)
                {
                    return result;
                }
            }

            return null;
        }

        /// <summary>
        /// Adds an existing group as a child.
        /// </summary>
        /// <param name="group">The group to adopt. It is not copied or disposed here.</param>
        /// <returns>The group that was added.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="group"/> is <see langword="null"/>.</exception>
        public KeePassGroup Add(KeePassGroup group)
        {
            ArgumentNullException.ThrowIfNull(group);
            this.groups.Add(group);
            return group;
        }

        /// <summary>
        /// Adds an existing entry to this group.
        /// </summary>
        /// <param name="entry">The entry to adopt. It is not copied or disposed here.</param>
        /// <returns>The entry that was added.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="entry"/> is <see langword="null"/>.</exception>
        public KeePassEntry Add(KeePassEntry entry)
        {
            ArgumentNullException.ThrowIfNull(entry);
            this.entries.Add(entry);
            return entry;
        }

        /// <summary>
        /// Enumerates this group's entries and then its child groups.
        /// </summary>
        /// <returns>An enumerator over the objects directly beneath this group.</returns>
        public IEnumerator<object> GetEnumerator()
        {
            foreach (var entry in this.entries)
            {
                yield return entry;
            }

            foreach (var group in this.groups)
            {
                yield return group;
            }
        }

        /// <summary>
        /// Returns the non-generic enumerator, which is this group's entries and
        /// then its child groups.
        /// </summary>
        /// <returns>An enumerator over the objects directly beneath this group.</returns>
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator()
        {
            return this.GetEnumerator();
        }

        /// <summary>
        /// Disposes every entry and every descendant group, and through them every
        /// field value. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            foreach (var entry in this.entries)
            {
                entry.Dispose();
            }

            foreach (var group in this.groups)
            {
                group.Dispose();
            }

            this.disposed = true;
        }

        /// <summary>
        /// Whether a merge should take the source's version of an entry.
        /// </summary>
        /// <param name="target">The entry in the database being merged into.</param>
        /// <param name="source">The entry in the database being merged from.</param>
        /// <param name="strategy">The strategy in force.</param>
        /// <returns><see langword="true"/> to replace the target's entry.</returns>
        internal static bool ShouldReplace(KeePassEntry target, KeePassEntry source, KeePassMergeStrategy strategy)
        {
            return ShouldReplace(target.Times.LastModificationTime, source.Times.LastModificationTime, strategy);
        }

        /// <summary>
        /// Whether a merge should take the source's version of a group.
        /// </summary>
        /// <param name="target">The group in the database being merged into.</param>
        /// <param name="source">The group in the database being merged from.</param>
        /// <param name="strategy">The strategy in force.</param>
        /// <returns><see langword="true"/> to replace the target's group.</returns>
        internal static bool ShouldReplace(KeePassGroup target, KeePassGroup source, KeePassMergeStrategy strategy)
        {
            return ShouldReplace(target.Times.LastModificationTime, source.Times.LastModificationTime, strategy);
        }

        /// <summary>
        /// Returns this group and every descendant the predicate accepts.
        /// </summary>
        /// <param name="predicate">The test to apply to each group.</param>
        /// <returns>The matching groups, in depth-first order.</returns>
        internal IEnumerable<KeePassGroup> FindGroups(Func<KeePassGroup, bool> predicate)
        {
            if (predicate(this))
            {
                yield return this;
            }

            foreach (var group in this.groups)
            {
                foreach (var match in group.FindGroups(predicate))
                {
                    yield return match;
                }
            }
        }

        /// <summary>
        /// Returns every descendant entry the predicate accepts.
        /// </summary>
        /// <param name="predicate">The test to apply to each entry.</param>
        /// <returns>The matching entries, in depth-first order.</returns>
        internal IEnumerable<KeePassEntry> FindEntries(Func<KeePassEntry, bool> predicate)
        {
            foreach (var entry in this.entries)
            {
                if (predicate(entry))
                {
                    yield return entry;
                }
            }

            foreach (var group in this.groups)
            {
                foreach (var match in group.FindEntries(predicate))
                {
                    yield return match;
                }
            }
        }

        /// <summary>
        /// Visits this group and everything beneath it, in depth-first order.
        /// </summary>
        /// <param name="onGroup">Called for each group, or <see langword="null"/> to skip groups.</param>
        /// <param name="onEntry">Called for each entry, or <see langword="null"/> to skip entries.</param>
        internal void Walk(Action<KeePassGroup>? onGroup, Action<KeePassEntry>? onEntry)
        {
            onGroup?.Invoke(this);
            foreach (var entry in this.entries)
            {
                onEntry?.Invoke(entry);
            }

            foreach (var group in this.groups)
            {
                group.Walk(onGroup, onEntry);
            }
        }

        /// <summary>
        /// Merges a source group's children into this one, matching by identifier and
        /// moving anything that changed.
        /// </summary>
        /// <param name="source">The group to merge from. It is not modified.</param>
        /// <param name="targetRoot">The root of the tree being merged into, for lookups.</param>
        /// <param name="targetParent">The group new objects are added to.</param>
        /// <param name="targetBinaryPool">The pool attachments are copied into.</param>
        /// <param name="binaryReferences">
        /// A map from a source record to its index in <paramref name="targetBinaryPool"/>,
        /// so a record shared by several entries is copied once.
        /// </param>
        /// <param name="strategy">The strategy in force.</param>
        internal void MergeFrom(
            KeePassGroup source,
            KeePassGroup targetRoot,
            KeePassGroup targetParent,
            KeePassBinaryPool targetBinaryPool,
            Dictionary<KeePassBinaryRecord, int> binaryReferences,
            KeePassMergeStrategy strategy)
        {
            foreach (var sourceEntry in source.Entries)
            {
                var targetEntry = targetRoot.FindEntry(entry => entry.Id == sourceEntry.Id);
                if (targetEntry is null)
                {
                    targetParent.entries.Add(sourceEntry.Clone(targetBinaryPool, binaryReferences));
                }
                else if (ShouldReplace(targetEntry, sourceEntry, strategy))
                {
                    targetEntry.CopyFrom(sourceEntry, targetBinaryPool, binaryReferences);
                    targetParent.MoveHere(targetEntry, targetRoot);
                }
            }

            foreach (var sourceGroup in source.Groups)
            {
                var targetGroup = targetRoot.FindGroup(group => group.Id == sourceGroup.Id);
                if (targetGroup is null)
                {
                    targetGroup = sourceGroup.CloneState();
                    targetParent.groups.Add(targetGroup);
                }
                else if (ShouldReplace(targetGroup, sourceGroup, strategy))
                {
                    targetGroup.CopyFrom(sourceGroup);
                    if (!targetGroup.Contains(targetParent))
                    {
                        targetParent.MoveHere(targetGroup, targetRoot);
                    }
                }

                targetGroup.MergeFrom(sourceGroup, targetRoot, targetGroup, targetBinaryPool, binaryReferences, strategy);
            }
        }

        /// <summary>
        /// Copies a group's own settings, times, tags and custom data onto this one.
        /// Its children are not touched.
        /// </summary>
        /// <param name="source">The group to copy from.</param>
        internal void CopyFrom(KeePassGroup source)
        {
            this.Name = source.Name;
            this.Notes = source.Notes;
            this.IconId = source.IconId;
            this.CustomIconId = source.CustomIconId;
            KeePassModelCopy.Times(this.Times, source.Times);
            this.IsExpanded = source.IsExpanded;
            this.DefaultAutoTypeSequence = source.DefaultAutoTypeSequence;
            this.EnableAutoType = source.EnableAutoType;
            this.EnableSearching = source.EnableSearching;
            this.LastTopVisibleEntryId = source.LastTopVisibleEntryId;
            this.PreviousParentGroupId = source.PreviousParentGroupId;
            KeePassModelCopy.List(this.tags, source.tags);
            KeePassModelCopy.CustomData(this.CustomData, source.CustomData);
        }

        private static bool ShouldReplace(
            DateTimeOffset? targetModificationTime,
            DateTimeOffset? sourceModificationTime,
            KeePassMergeStrategy strategy)
        {
            return strategy switch
            {
                KeePassMergeStrategy.KeepTarget => false,
                KeePassMergeStrategy.PreferSource => true,
                KeePassMergeStrategy.NewestModification => sourceModificationTime > targetModificationTime,
                _ => false,
            };
        }

        private KeePassGroup CloneState()
        {
            var clone = new KeePassGroup(this.Name) { Id = this.Id };
            clone.CopyFrom(this);
            return clone;
        }

        private bool Contains(KeePassGroup group)
        {
            if (ReferenceEquals(this, group))
            {
                return true;
            }

            return this.groups.Any(child => child.Contains(group));
        }

        private void MoveHere(KeePassGroup group, KeePassGroup root)
        {
            root.Remove(group);
            this.groups.Add(group);
        }

        private void MoveHere(KeePassEntry entry, KeePassGroup root)
        {
            root.Remove(entry);
            this.entries.Add(entry);
        }

        private bool Remove(KeePassGroup group)
        {
            if (this.groups.Remove(group))
            {
                return true;
            }

            return this.groups.Any(child => child.Remove(group));
        }

        private bool Remove(KeePassEntry entry)
        {
            if (this.entries.Remove(entry))
            {
                return true;
            }

            return this.groups.Any(child => child.Remove(entry));
        }
    }

    /// <summary>
    /// An entry: a titled collection of key and value fields, with optional history
    /// and attachments.
    /// </summary>
    /// <remarks>
    /// <c>Title</c>, <c>UserName</c>, <c>Password</c> and <c>Url</c> are ordinary
    /// fields with well-known keys, so they are properties over
    /// <see cref="Get(string)"/> and <see cref="Set(string, string)"/>. The
    /// distinction that matters is protection: assigning
    /// <see cref="Password"/> writes an <em>unprotected</em> field, which is how
    /// KeePass itself marks a value as not secret. Use
    /// <see cref="Set(string, ProtectedValue)"/> with a protected value for a secret.
    /// </remarks>
    public sealed class KeePassEntry : IDisposable
    {
        private readonly List<KeePassEntryField> fields = [];
        private readonly List<string> tags = [];
        private readonly List<KeePassEntry> history = [];
        private readonly List<KeePassAttachment> attachments = [];
        private bool disposed;

        /// <summary>
        /// Gets the identifier this entry is matched by when two databases are
        /// merged, and sets it inside this assembly when a document is read. The
        /// default is a fresh random identifier.
        /// </summary>
        public KdbxUuid Id { get; internal set; } = KdbxUuid.NewRandom();

        /// <summary>
        /// Gets or sets the index of a KeePass built-in icon.
        /// </summary>
        public int IconId
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the identifier of a custom icon this entry shows. The default
        /// is <see cref="KdbxUuid.Zero"/>, which means the built-in icon.
        /// </summary>
        public KdbxUuid CustomIconId { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets the text colour. The default is <see cref="KdbxColor.Empty"/>,
        /// which means the client's own colour.
        /// </summary>
        public KdbxColor ForegroundColor { get; set; } = KdbxColor.Empty;

        /// <summary>
        /// Gets or sets the background colour. The default is
        /// <see cref="KdbxColor.Empty"/>, which means the client's own colour.
        /// </summary>
        public KdbxColor BackgroundColor { get; set; } = KdbxColor.Empty;

        /// <summary>
        /// Gets or sets a URL that overrides the <c>URL</c> field when a client acts
        /// on the entry. The default is empty.
        /// </summary>
        public string OverrideUrl { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets a value indicating whether a client offers to rate the entry's
        /// strength. The default is <see langword="true"/>.
        /// </summary>
        public bool QualityCheck { get; set; } = true;

        /// <summary>
        /// Gets or sets the identifier of the group this entry was in before it moved.
        /// The default is <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid PreviousParentGroupId { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets the entry's timestamps.
        /// </summary>
        public KeePassTimes Times { get; } = new();

        /// <summary>
        /// Gets the entry's auto-type settings.
        /// </summary>
        public KeePassAutoType AutoType { get; } = new();

        /// <summary>
        /// Gets the entry's custom data.
        /// </summary>
        public KeePassCustomData CustomData { get; } = new();

        /// <summary>
        /// Gets the entry's fields, in document order.
        /// </summary>
        public IReadOnlyList<KeePassEntryField> Fields => this.fields;

        /// <summary>
        /// Gets the entry's history snapshots, oldest first. A snapshot is a
        /// <see cref="KeePassEntry"/> with the same identifier.
        /// </summary>
        public IReadOnlyList<KeePassEntry> History => this.history;

        /// <summary>
        /// Gets the entry's attachments, in document order.
        /// </summary>
        public IReadOnlyList<KeePassAttachment> Attachments => this.attachments;

        /// <summary>
        /// Gets the entry's tags, which may be edited in place.
        /// </summary>
        public IList<string> Tags => this.tags;

        /// <summary>
        /// Gets or sets the <c>Title</c> field, which is the entry's name.
        /// </summary>
        public string Title
        {
            get => this.Get("Title");
            set => this.Set("Title", value);
        }

        /// <summary>
        /// Gets or sets the <c>UserName</c> field.
        /// </summary>
        public string UserName
        {
            get => this.Get("UserName");
            set => this.Set("UserName", value);
        }

        /// <summary>
        /// Gets or sets the Password field as a CLR string.
        /// </summary>
        /// <remarks>
        /// This copies secret bytes into an immutable <see cref="string"/>.
        /// Prefer <see cref="GetProtected"/> when the value must stay wrapped.
        /// </remarks>
        public string Password
        {
            get => this.Get("Password");
            set => this.Set("Password", value);
        }

        /// <summary>
        /// Gets or sets the <c>URL</c> field.
        /// </summary>
        public string Url
        {
            get => this.Get("URL");
            set => this.Set("URL", value);
        }

        /// <summary>
        /// Reads a field as a string.
        /// </summary>
        /// <param name="key">
        /// The field key, compared with <see cref="StringComparison.Ordinal"/>.
        /// </param>
        /// <returns>
        /// The field's text, or <see cref="string.Empty"/> when there is no such
        /// field. The value is a <see cref="string"/>, so a secret read this way is
        /// in the managed heap until the collector takes it.
        /// </returns>
        public string Get(string key)
        {
            return this.GetProtected(key)?.RevealText() ?? string.Empty;
        }

        /// <summary>
        /// Returns the protected field value without copying it to a CLR string.
        /// </summary>
        /// <param name="key">The field key, compared with <see cref="StringComparison.Ordinal"/>.</param>
        /// <returns>
        /// The value, or <see langword="null"/> when there is no such field. The
        /// value belongs to the entry and is disposed with it.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
        public ProtectedValue? GetProtected(string key)
        {
            ArgumentNullException.ThrowIfNull(key);
            foreach (var field in this.fields)
            {
                if (string.Equals(field.Key, key, StringComparison.Ordinal))
                {
                    return field.Value;
                }
            }

            return null;
        }

        /// <summary>
        /// Sets a field to an unprotected value.
        /// </summary>
        /// <param name="key">The field key.</param>
        /// <param name="value">The text, which is not held protected in memory.</param>
        public void Set(string key, string value)
        {
            this.Set(key, ProtectedValue.FromText(value));
        }

        /// <summary>
        /// Sets a field, replacing any value already under that key and disposing it.
        /// </summary>
        /// <param name="key">The field key, which may not be null, empty or whitespace.</param>
        /// <param name="value">The value, which the entry takes ownership of.</param>
        /// <exception cref="ArgumentException"><paramref name="key"/> is null, empty or whitespace.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        public void Set(string key, ProtectedValue value)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(key);
            ArgumentNullException.ThrowIfNull(value);
            for (var index = 0; index < this.fields.Count; index++)
            {
                if (string.Equals(this.fields[index].Key, key, StringComparison.Ordinal))
                {
                    this.fields[index].Value.Dispose();
                    this.fields[index] = new KeePassEntryField(key, value);
                    return;
                }
            }

            this.fields.Add(new KeePassEntryField(key, value));
        }

        /// <summary>
        /// Removes a field and disposes its value.
        /// </summary>
        /// <param name="key">The field key.</param>
        /// <returns><see langword="true"/> if a field was removed.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
        public bool Remove(string key)
        {
            ArgumentNullException.ThrowIfNull(key);
            for (var index = 0; index < this.fields.Count; index++)
            {
                if (string.Equals(this.fields[index].Key, key, StringComparison.Ordinal))
                {
                    var field = this.fields[index];
                    this.fields.RemoveAt(index);
                    field.Dispose();
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Copies the current fields into a new history snapshot and appends it.
        /// </summary>
        /// <returns>
        /// The snapshot, which the entry owns and disposes. A client calls this
        /// before it changes an entry, which is what makes a revision a revision.
        /// </returns>
        public KeePassEntry AddHistorySnapshot()
        {
            var snapshot = new KeePassEntry { Id = this.Id };
            foreach (var field in this.fields)
            {
                snapshot.fields.Add(field.Clone());
            }

            this.history.Add(snapshot);
            return snapshot;
        }

        /// <summary>
        /// Appends an existing snapshot to this entry's history.
        /// </summary>
        /// <param name="snapshot">The snapshot, which the entry takes ownership of.</param>
        /// <exception cref="ArgumentNullException"><paramref name="snapshot"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="snapshot"/> does not carry this entry's identifier, which
        /// is what ties a revision to the entry it revises.
        /// </exception>
        public void AddHistorySnapshot(KeePassEntry snapshot)
        {
            ArgumentNullException.ThrowIfNull(snapshot);
            if (snapshot.Id != this.Id)
            {
                throw new ArgumentException("A history snapshot must use its parent entry UUID.", nameof(snapshot));
            }

            this.history.Add(snapshot);
        }

        /// <summary>
        /// Attaches a binary from a pool to this entry.
        /// </summary>
        /// <remarks>
        /// Before saving, the binary must belong to the destination database's
        /// binary pool. A binary from another pool is rejected.
        /// </remarks>
        /// <param name="name">The file name a client shows.</param>
        /// <param name="binary">The record holding the bytes.</param>
        /// <returns>The attachment that was added.</returns>
        public KeePassAttachment AddAttachment(string name, KeePassBinaryRecord binary)
        {
            var attachment = new KeePassAttachment(name, binary);
            this.attachments.Add(attachment);
            return attachment;
        }

        /// <summary>
        /// Attaches a pool record to this entry by index, as a KDBX 4 document does.
        /// </summary>
        /// <param name="name">The file name a client shows.</param>
        /// <param name="binaryReference">The index into <see cref="KeePassBinaryPool.Records"/>.</param>
        /// <returns>The attachment that was added.</returns>
        public KeePassAttachment AddAttachmentReference(string name, int binaryReference)
        {
            var attachment = new KeePassAttachment(name, binaryReference);
            this.attachments.Add(attachment);
            return attachment;
        }

        /// <summary>
        /// Disposes every field value and every history snapshot, which is what wipes
        /// the buffers holding this entry's secrets. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            foreach (var field in this.fields)
            {
                field.Dispose();
            }

            this.fields.Clear();
            foreach (var snapshot in this.history)
            {
                snapshot.Dispose();
            }

            this.history.Clear();
            this.disposed = true;
        }

        /// <summary>
        /// Copies an entry into a new one, with the same identifier, into a pool a
        /// merge owns.
        /// </summary>
        /// <param name="targetBinaryPool">The pool attachments are copied into.</param>
        /// <param name="binaryReferences">
        /// A map from a source record to its index in <paramref name="targetBinaryPool"/>.
        /// </param>
        /// <returns>A new entry holding the same fields, history and attachments.</returns>
        internal KeePassEntry Clone(KeePassBinaryPool targetBinaryPool, Dictionary<KeePassBinaryRecord, int> binaryReferences)
        {
            var clone = new KeePassEntry { Id = this.Id };
            clone.CopyFrom(this, targetBinaryPool, binaryReferences);
            return clone;
        }

        /// <summary>
        /// Copies an entry's fields, settings, times, history and attachments onto
        /// this one, disposing what it replaces.
        /// </summary>
        /// <param name="source">The entry to copy from.</param>
        /// <param name="targetBinaryPool">The pool attachments are copied into.</param>
        /// <param name="binaryReferences">
        /// A map from a source record to its index in <paramref name="targetBinaryPool"/>.
        /// </param>
        internal void CopyFrom(
            KeePassEntry source,
            KeePassBinaryPool targetBinaryPool,
            Dictionary<KeePassBinaryRecord, int> binaryReferences)
        {
            foreach (var field in this.fields)
            {
                field.Dispose();
            }

            foreach (var snapshot in this.history)
            {
                snapshot.Dispose();
            }

            this.fields.Clear();
            this.history.Clear();
            foreach (var field in source.fields)
            {
                this.fields.Add(field.Clone());
            }

            this.IconId = source.IconId;
            this.CustomIconId = source.CustomIconId;
            this.ForegroundColor = source.ForegroundColor;
            this.BackgroundColor = source.BackgroundColor;
            this.OverrideUrl = source.OverrideUrl;
            this.QualityCheck = source.QualityCheck;
            this.PreviousParentGroupId = source.PreviousParentGroupId;
            KeePassModelCopy.Times(this.Times, source.Times);
            this.AutoType.CopyFrom(source.AutoType);
            KeePassModelCopy.CustomData(this.CustomData, source.CustomData);
            KeePassModelCopy.List(this.tags, source.tags);

            foreach (var snapshot in source.history)
            {
                this.history.Add(snapshot.Clone(targetBinaryPool, binaryReferences));
            }

            this.attachments.Clear();
            foreach (var attachment in source.attachments)
            {
                if (attachment.Binary is null)
                {
                    continue;
                }

                if (!binaryReferences.TryGetValue(attachment.Binary, out var reference))
                {
                    var data = new byte[attachment.Binary.Length];
                    KdbxMemoryTestHooks.TrackSensitiveBuffer(data);
                    try
                    {
                        attachment.Binary.CopyTo(data);
                        targetBinaryPool.Add(data, attachment.Binary.IsProtected);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(data);
                    }

                    reference = targetBinaryPool.Records.Count - 1;
                    binaryReferences.Add(attachment.Binary, reference);
                }

                var clonedAttachment = new KeePassAttachment(attachment.Name, reference)
                {
                    Binary = targetBinaryPool.Records[reference],
                };
                this.attachments.Add(clonedAttachment);
            }
        }
    }

    /// <summary>
    /// One field of an entry: a key and a value, disposable because the value holds
    /// bytes.
    /// </summary>
    public sealed class KeePassEntryField : IDisposable
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassEntryField"/> class.
        /// </summary>
        /// <param name="key">The key, which may not be null, empty or whitespace.</param>
        /// <param name="value">The value, which the field takes ownership of.</param>
        public KeePassEntryField(string key, ProtectedValue value)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(key);
            ArgumentNullException.ThrowIfNull(value);
            this.Key = key;
            this.Value = value;
        }

        /// <summary>
        /// Gets the key.
        /// </summary>
        public string Key
        {
            get;
        }

        /// <summary>
        /// Gets the value.
        /// </summary>
        public ProtectedValue Value
        {
            get; private set;
        }

        /// <summary>
        /// Creates an independent copy, with a new protected value if this one is
        /// protected.
        /// </summary>
        /// <returns>A new field with the same key and the same plaintext.</returns>
        public KeePassEntryField Clone()
        {
            return new KeePassEntryField(this.Key, this.Value.Clone());
        }

        /// <summary>
        /// Replaces the value, keeping the protection the current value has.
        /// </summary>
        /// <param name="value">The new text.</param>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        public void Replace(string value)
        {
            ArgumentNullException.ThrowIfNull(value);
            var replacement = ProtectedValue.FromText(value, this.Value.IsProtected);
            this.Value.Dispose();
            this.Value = replacement;
        }

        /// <summary>
        /// Clears the value's bytes. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            this.Value.Dispose();
        }
    }

    /// <summary>
    /// An entry's auto-type settings: whether auto-type is on, how the client
    /// obfuscates what it types, and which sequence to use for which window.
    /// </summary>
    /// <remarks>
    /// Auto-type is what a client sends keystrokes to another window. Nothing here
    /// performs it: this is the stored configuration, and a headless library has no
    /// window to type into. The sequences are stored verbatim, including the
    /// <c>{DELAY}</c>, <c>{CLEARFIELD}</c> and window-class matching a client expects.
    /// </remarks>
    public sealed class KeePassAutoType
    {
        private readonly List<KeePassAutoTypeAssociation> associations = [];

        /// <summary>
        /// Gets or sets a value indicating whether auto-type is enabled. The default
        /// is <see langword="true"/>.
        /// </summary>
        public bool Enabled { get; set; } = true;

        /// <summary>
        /// Gets or sets the level of obfuscation a client applies to the window title
        /// when it reports an auto-type match. The default, 0, is none.
        /// </summary>
        public int DataTransferObfuscation
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the sequence a client uses when no association matches. The
        /// default is empty.
        /// </summary>
        public string DefaultSequence { get; set; } = string.Empty;

        /// <summary>
        /// Gets the associations, in document order.
        /// </summary>
        public IReadOnlyList<KeePassAutoTypeAssociation> Associations => this.associations;

        /// <summary>
        /// Adds an association between a window and a sequence.
        /// </summary>
        /// <param name="window">The window title or class pattern to match.</param>
        /// <param name="keystrokeSequence">The sequence to type.</param>
        /// <returns>The association that was added.</returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="window"/> or <paramref name="keystrokeSequence"/> is
        /// <see langword="null"/>.
        /// </exception>
        public KeePassAutoTypeAssociation AddAssociation(string window, string keystrokeSequence)
        {
            ArgumentNullException.ThrowIfNull(window);
            ArgumentNullException.ThrowIfNull(keystrokeSequence);
            var association = new KeePassAutoTypeAssociation(window, keystrokeSequence);
            this.associations.Add(association);
            return association;
        }

        /// <summary>
        /// Copies an auto-type block onto this one, replacing its associations.
        /// </summary>
        /// <param name="source">The block to copy from.</param>
        internal void CopyFrom(KeePassAutoType source)
        {
            this.Enabled = source.Enabled;
            this.DataTransferObfuscation = source.DataTransferObfuscation;
            this.DefaultSequence = source.DefaultSequence;
            this.associations.Clear();
            this.associations.AddRange(source.associations);
        }
    }

    /// <summary>
    /// One auto-type association.
    /// </summary>
    /// <param name="Window">The window title or class pattern to match.</param>
    /// <param name="KeystrokeSequence">The sequence to type when it matches.</param>
    public sealed record KeePassAutoTypeAssociation(string Window, string KeystrokeSequence);

    /// <summary>
    /// The field-by-field copy a merge performs, in one place.
    /// </summary>
    internal static class KeePassModelCopy
    {
        /// <summary>
        /// Copies every field of one timestamp block onto another.
        /// </summary>
        /// <param name="target">The block to write into.</param>
        /// <param name="source">The block to read from.</param>
        public static void Times(KeePassTimes target, KeePassTimes source)
        {
            target.LastModificationTime = source.LastModificationTime;
            target.CreationTime = source.CreationTime;
            target.LastAccessTime = source.LastAccessTime;
            target.ExpiryTime = source.ExpiryTime;
            target.Expires = source.Expires;
            target.UsageCount = source.UsageCount;
            target.LocationChanged = source.LocationChanged;
        }

        /// <summary>
        /// Replaces a custom data store with a copy of another.
        /// </summary>
        /// <param name="target">The store to replace.</param>
        /// <param name="source">The store to copy.</param>
        public static void CustomData(KeePassCustomData target, KeePassCustomData source)
        {
            target.Clear();
            foreach (var item in source.Items)
            {
                target.Set(item.Key, item.Value, item.LastModificationTime);
            }
        }

        /// <summary>
        /// Replaces a list with a copy of another.
        /// </summary>
        /// <typeparam name="T">The element type.</typeparam>
        /// <param name="target">The list to replace.</param>
        /// <param name="source">The list to copy.</param>
        public static void List<T>(List<T> target, List<T> source)
        {
            target.Clear();
            target.AddRange(source);
        }
    }
}
