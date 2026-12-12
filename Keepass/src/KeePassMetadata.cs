namespace Neotales.KeePass
{

    /// <summary>
    /// A database's <c>Meta</c> element: the settings rather than the values.
    /// </summary>
    /// <remarks>
    /// None of this is secret. It is the part of a KDBX document a client shows in
    /// its settings dialog, and the part that decides how the client treats the
    /// values: the memory-protection policy says which fields are protected, the
    /// history limits say how much of a change is kept, and the recycle bin says
    /// whether a deletion is a deletion.
    /// </remarks>
    public sealed class KeePassMeta
    {
        private readonly List<KeePassCustomIcon> customIcons = [];
        private readonly List<ReadOnlyMemory<byte>> legacyBinaries = [];
        private readonly List<bool> legacyBinaryProtection = [];
        private readonly Dictionary<int, int> legacyBinaryIds = [];

        /// <summary>
        /// Gets or sets the name of the tool that wrote the file. The default names
        /// this library, which is what a database it creates should say.
        /// </summary>
        public string Generator { get; set; } = "Neotales.KeePass";

        /// <summary>
        /// Gets or sets the Base64 header hash the last writer recorded, which is how
        /// a client detects that the file changed underneath it.
        /// </summary>
        public string? HeaderHash
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the settings were last changed.
        /// </summary>
        public DateTimeOffset? SettingsChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the database's display name. The default is empty.
        /// </summary>
        public string DatabaseName { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets when <see cref="DatabaseName"/> last changed.
        /// </summary>
        public DateTimeOffset? DatabaseNameChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the database's description. The default is empty.
        /// </summary>
        public string DatabaseDescription { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets when <see cref="DatabaseDescription"/> last changed.
        /// </summary>
        public DateTimeOffset? DatabaseDescriptionChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the user name new entries start with. The default is empty.
        /// </summary>
        public string DefaultUserName { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets when <see cref="DefaultUserName"/> last changed.
        /// </summary>
        public DateTimeOffset? DefaultUserNameChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets how long a history entry is kept, in days. The default is
        /// 365; -1 disables the limit.
        /// </summary>
        public int MaintenanceHistoryDays { get; set; } = 365;

        /// <summary>
        /// Gets or sets the colour a client shows the database in. The default is
        /// <see cref="KdbxColor.Empty"/>, which means the client picks.
        /// </summary>
        public KdbxColor Color { get; set; } = KdbxColor.Empty;

        /// <summary>
        /// Gets or sets when the master key last changed.
        /// </summary>
        public DateTimeOffset? MasterKeyChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets how many days after the last change the client recommends
        /// changing the master key. The default, -1, is never.
        /// </summary>
        public int MasterKeyChangeRec { get; set; } = -1;

        /// <summary>
        /// Gets or sets how many days after the last change the client forces a
        /// change. The default, -1, is never.
        /// </summary>
        public int MasterKeyChangeForce { get; set; } = -1;

        /// <summary>
        /// Gets or sets a value indicating whether the client forces a master-key
        /// change once and then stops. The default is <see langword="false"/>.
        /// </summary>
        public bool MasterKeyChangeForceOnce
        {
            get; set;
        }

        /// <summary>
        /// Gets the memory-protection policy, which says which fields a client marks
        /// protected by default.
        /// </summary>
        public KeePassMemoryProtection MemoryProtection { get; } = new();

        /// <summary>
        /// Gets or sets a value indicating whether deleted entries go to a recycle
        /// bin group. The default is <see langword="true"/>.
        /// </summary>
        public bool RecycleBinEnabled { get; set; } = true;

        /// <summary>
        /// Gets or sets the identifier of the group that is the recycle bin. The
        /// default is <see cref="KdbxUuid.Zero"/>, which means the client chooses.
        /// </summary>
        public KdbxUuid RecycleBinUuid { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets when the recycle bin group last changed.
        /// </summary>
        public DateTimeOffset? RecycleBinChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the identifier of the group holding entry templates. The
        /// default is <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid EntryTemplatesGroupUuid { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets when the entry templates group last changed.
        /// </summary>
        public DateTimeOffset? EntryTemplatesGroupChanged
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the identifier of the group a client had selected. The
        /// default is <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid LastSelectedGroupUuid { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets the identifier of the topmost group a client had visible. The
        /// default is <see cref="KdbxUuid.Zero"/>.
        /// </summary>
        public KdbxUuid LastTopVisibleGroupUuid { get; set; } = KdbxUuid.Zero;

        /// <summary>
        /// Gets or sets how many revisions of an entry a client keeps. The default is
        /// 10; 0 disables history.
        /// </summary>
        public int HistoryMaxItems { get; set; } = 10;

        /// <summary>
        /// Gets or sets the largest history a client keeps, in bytes. The default is
        /// 6 MiB.
        /// </summary>
        public long HistoryMaxSize { get; set; } = 6 * 1024 * 1024;

        /// <summary>
        /// Gets the database's custom data, which is a small key and value store of
        /// the implementation's own.
        /// </summary>
        public KeePassCustomData CustomData { get; } = new();

        /// <summary>
        /// Gets the custom icons the database defines, in document order.
        /// </summary>
        public IReadOnlyList<KeePassCustomIcon> CustomIcons => this.customIcons;

        /// <summary>
        /// Gets the KDBX 3 inline binaries the document carried, in document order.
        /// A KDBX 4 database has none.
        /// </summary>
        public IReadOnlyList<ReadOnlyMemory<byte>> LegacyBinaries => this.legacyBinaries;

        /// <summary>
        /// Defines a custom icon.
        /// </summary>
        /// <param name="id">The identifier entries refer to it by.</param>
        /// <param name="data">The icon bytes, which are copied.</param>
        /// <param name="name">The name a client shows, or <see langword="null"/> for none.</param>
        /// <param name="lastModificationTime">When the icon last changed, or <see langword="null"/> for unknown.</param>
        /// <returns>The icon that was added.</returns>
        public KeePassCustomIcon AddCustomIcon(
            KdbxUuid id,
            ReadOnlySpan<byte> data,
            string? name = null,
            DateTimeOffset? lastModificationTime = null)
        {
            var icon = new KeePassCustomIcon(id, data, name, lastModificationTime);
            this.customIcons.Add(icon);
            return icon;
        }

        /// <summary>
        /// Records a KDBX 3 inline binary.
        /// </summary>
        /// <param name="data">The bytes, which are copied.</param>
        public void AddLegacyBinary(ReadOnlySpan<byte> data)
        {
            this.legacyBinaries.Add(data.ToArray());
            this.legacyBinaryProtection.Add(false);
        }

        /// <summary>Gets the legacy ID-to-pool-index mapping.</summary>
        internal IReadOnlyDictionary<int, int> LegacyBinaryIds => this.legacyBinaryIds;

        /// <summary>Records a legacy binary and its inner-stream protection flag.</summary>
        /// <param name="data">The decoded binary.</param>
        /// <param name="isProtected">Whether the binary was protected.</param>
        /// <param name="id">The legacy binary ID.</param>
        internal void AddLegacyBinary(ReadOnlySpan<byte> data, bool isProtected, int id)
        {
            this.legacyBinaryIds.Add(id, this.legacyBinaries.Count);
            this.legacyBinaries.Add(data.ToArray());
            this.legacyBinaryProtection.Add(isProtected);
        }

        /// <summary>Gets the protection flag for a legacy binary.</summary>
        /// <param name="index">The binary index.</param>
        /// <returns>Whether the binary was protected.</returns>
        internal bool LegacyBinaryIsProtected(int index) => this.legacyBinaryProtection[index];
    }

    /// <summary>
    /// Which fields a KDBX document marks protected by default.
    /// </summary>
    /// <remarks>
    /// The default protects the password and nothing else, which is what KeePass and
    /// KeePassXC do. A document is read with whatever it says, and a writer does not
    /// change it: a client that protects its own titles is entitled to.
    /// </remarks>
    public sealed class KeePassMemoryProtection
    {
        /// <summary>
        /// Gets or sets a value indicating whether new titles are protected. The
        /// default is <see langword="false"/>.
        /// </summary>
        public bool ProtectTitle
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether new user names are protected. The
        /// default is <see langword="false"/>.
        /// </summary>
        public bool ProtectUserName
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether new passwords are protected. The
        /// default is <see langword="true"/>.
        /// </summary>
        public bool ProtectPassword { get; set; } = true;

        /// <summary>
        /// Gets or sets a value indicating whether new URLs are protected. The
        /// default is <see langword="false"/>.
        /// </summary>
        public bool ProtectUrl
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether new notes are protected. The
        /// default is <see langword="false"/>.
        /// </summary>
        public bool ProtectNotes
        {
            get; set;
        }
    }

    /// <summary>
    /// One custom icon a database defines.
    /// </summary>
    public sealed class KeePassCustomIcon
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassCustomIcon"/> class. A
        /// <see cref="KeePassMeta.AddCustomIcon(KdbxUuid, ReadOnlySpan{byte}, string?, DateTimeOffset?)"/>
        /// is the public way to make one.
        /// </summary>
        /// <param name="id">The identifier entries refer to this icon by.</param>
        /// <param name="data">The icon bytes, which are copied.</param>
        /// <param name="name">The name a client shows, or <see langword="null"/> for none.</param>
        /// <param name="lastModificationTime">When the icon last changed, or <see langword="null"/> for unknown.</param>
        internal KeePassCustomIcon(KdbxUuid id, ReadOnlySpan<byte> data, string? name, DateTimeOffset? lastModificationTime)
        {
            this.Id = id;
            this.Data = data.ToArray();
            this.Name = name;
            this.LastModificationTime = lastModificationTime;
        }

        /// <summary>
        /// Gets the identifier entries refer to this icon by.
        /// </summary>
        public KdbxUuid Id
        {
            get;
        }

        /// <summary>
        /// Gets the icon bytes. They are not secret, so they are not held protected
        /// in memory.
        /// </summary>
        public ReadOnlyMemory<byte> Data
        {
            get;
        }

        /// <summary>
        /// Gets or sets the name a client shows, or <see langword="null"/> for none.
        /// </summary>
        public string? Name
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the icon last changed, or <see langword="null"/> for
        /// unknown.
        /// </summary>
        public DateTimeOffset? LastModificationTime
        {
            get; set;
        }
    }

    /// <summary>
    /// A database's custom data: a small ordered key and value store, each item
    /// carrying its own modification time.
    /// </summary>
    /// <remarks>
    /// KDBX reserves this for the writing implementation, so nothing here is
    /// interpreted by this library. It is preserved so that a round trip does not
    /// discard another implementation's settings.
    /// </remarks>
    public sealed class KeePassCustomData
    {
        private readonly List<KeePassCustomDataItem> items = [];

        /// <summary>
        /// Gets the items in document order.
        /// </summary>
        public IReadOnlyList<KeePassCustomDataItem> Items => this.items;

        /// <summary>
        /// Sets an item, replacing the value of an existing key in place or appending
        /// a new one.
        /// </summary>
        /// <param name="key">
        /// The key, compared with <see cref="StringComparison.Ordinal"/>. It may not
        /// be null, empty or whitespace.
        /// </param>
        /// <param name="value">The value, which may be empty but not null.</param>
        /// <param name="lastModificationTime">When the value last changed, or <see langword="null"/> for unknown.</param>
        /// <exception cref="ArgumentException"><paramref name="key"/> is null, empty or whitespace.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        public void Set(string key, string value, DateTimeOffset? lastModificationTime = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(key);
            ArgumentNullException.ThrowIfNull(value);

            for (var index = 0; index < this.items.Count; index++)
            {
                if (string.Equals(this.items[index].Key, key, StringComparison.Ordinal))
                {
                    this.items[index] = new KeePassCustomDataItem(key, value, lastModificationTime);
                    return;
                }
            }

            this.items.Add(new KeePassCustomDataItem(key, value, lastModificationTime));
        }

        /// <summary>
        /// Reads an item's value.
        /// </summary>
        /// <param name="key">The key, compared with <see cref="StringComparison.Ordinal"/>.</param>
        /// <param name="value">The value found, or <see langword="null"/>.</param>
        /// <returns><see langword="true"/> if an item with that key exists.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="key"/> is <see langword="null"/>.</exception>
        public bool TryGetValue(string key, out string? value)
        {
            ArgumentNullException.ThrowIfNull(key);
            foreach (var item in this.items)
            {
                if (string.Equals(item.Key, key, StringComparison.Ordinal))
                {
                    value = item.Value;
                    return true;
                }
            }

            value = null;
            return false;
        }

        /// <summary>
        /// Removes every item, which a copy does before replacing the whole set.
        /// </summary>
        internal void Clear()
        {
            this.items.Clear();
        }
    }

    /// <summary>
    /// One custom data item.
    /// </summary>
    /// <param name="Key">The key.</param>
    /// <param name="Value">The value.</param>
    /// <param name="LastModificationTime">When the value last changed, or <see langword="null"/> for unknown.</param>
    public sealed record KeePassCustomDataItem(string Key, string Value, DateTimeOffset? LastModificationTime);

    /// <summary>
    /// The four timestamps and two counters a KDBX entry or group carries.
    /// </summary>
    /// <remarks>
    /// KDBX gives an entry a modification time, a creation time, an access time, a
    /// location time, an optional expiry, a use count, and a flag saying whether the
    /// expiry is enforced. All of them are optional, and a document that omits one
    /// reads as <see langword="null"/> rather than as a default, because the
    /// difference between "never" and "not recorded" is a difference a client shows.
    /// </remarks>
    public sealed class KeePassTimes
    {
        /// <summary>
        /// Gets or sets when the entry or group last changed, or
        /// <see langword="null"/> for not recorded.
        /// </summary>
        public DateTimeOffset? LastModificationTime
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the entry or group was created, or
        /// <see langword="null"/> for not recorded.
        /// </summary>
        public DateTimeOffset? CreationTime
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the entry or group was last read, or
        /// <see langword="null"/> for not recorded.
        /// </summary>
        public DateTimeOffset? LastAccessTime
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the entry or group expires, or
        /// <see langword="null"/> for not recorded. It means nothing unless
        /// <see cref="Expires"/> is set.
        /// </summary>
        public DateTimeOffset? ExpiryTime
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether <see cref="ExpiryTime"/> is
        /// enforced. The default is <see langword="false"/>.
        /// </summary>
        public bool Expires
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets how many times the entry has been read. The default is zero.
        /// </summary>
        public ulong UsageCount
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets when the entry or group last moved, or
        /// <see langword="null"/> for not recorded.
        /// </summary>
        public DateTimeOffset? LocationChanged
        {
            get; set;
        }
    }

    /// <summary>
    /// An object a KDBX document lists as deleted, so that a synchronised copy can
    /// remove it too.
    /// </summary>
    /// <param name="Id">The identifier of the deleted object.</param>
    /// <param name="DeletionTime">When it was deleted.</param>
    public sealed record KeePassDeletedObject(KdbxUuid Id, DateTimeOffset DeletionTime);

    /// <summary>
    /// What a loaded database remembers about itself that the document model does not
    /// carry, and whether it can be written back without losing anything.
    /// </summary>
    /// <remarks>
    /// A KDBX document has no place to say "this file was protected with ChaCha20" or
    /// "this document held an element I did not understand". Both are facts about
    /// the *file* rather than about the entries, and both matter on a write: a writer
    /// that does not know them either downgrades the file's protection or silently
    /// discards data. So the facts are recorded here, and
    /// <see cref="CanSaveLosslessly"/> goes false the moment one of them would be
    /// lost.
    /// </remarks>
    public sealed class KeePassFormatState
    {
        private readonly List<string> saveBlockers = [];

        /// <summary>
        /// Gets the reasons this database cannot be written back without losing
        /// something, in the order they were found. Empty means it can.
        /// </summary>
        public IReadOnlyList<string> SaveBlockers => this.saveBlockers;

        /// <summary>
        /// Gets a value indicating whether this database can be written back without
        /// losing anything this library knows it holds.
        /// </summary>
        public bool CanSaveLosslessly => this.saveBlockers.Count == 0;

        /// <summary>
        /// Gets or sets the inner stream cipher used when this database was read.
        /// </summary>
        public KdbxInnerRandomStreamId InnerRandomStreamId { get; set; } = KdbxInnerRandomStreamId.ChaCha20;

        /// <summary>
        /// Records that this database holds something a write would discard, and so
        /// refuses to save it.
        /// </summary>
        /// <param name="reason">
        /// What would be lost, in a form a caller can show and act on. Recording the
        /// same reason twice is a no-op.
        /// </param>
        /// <exception cref="ArgumentException"><paramref name="reason"/> is null, empty or whitespace.</exception>
        public void RequireLosslessPreservation(string reason)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(reason);
            if (!this.saveBlockers.Contains(reason, StringComparer.Ordinal))
            {
                this.saveBlockers.Add(reason);
            }
        }
    }
}
