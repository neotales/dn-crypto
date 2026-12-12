using System.Globalization;
using System.Security.Cryptography;
using System.Xml;

namespace Neotales.KeePass
{

    /// <summary>
    /// Reads and writes the <c>Meta</c> element of a KDBX XML document: the
    /// generator name, the database name and description, the memory-protection
    /// policy, the recycle bin settings, the history limits, the custom icons, the
    /// legacy binaries and the custom data.
    /// </summary>
    /// <remarks>
    /// The standalone reader refuses unrecognised children. Database reads consume
    /// them in stream order and mark the database unsaveable, rather than silently
    /// discarding settings on a later write.
    /// </remarks>
    public static class KdbxXmlMetaCodec
    {
        /// <summary>
        /// Writes a <c>Meta</c> element.
        /// </summary>
        /// <param name="writer">The writer, positioned where the element goes.</param>
        /// <param name="meta">The metadata to write.</param>
        /// <param name="base64Timestamps">
        /// <see langword="true"/> to write timestamps as the Base64 second count
        /// KDBX 4 uses; <see langword="false"/> for the ISO 8601 round-trip string a
        /// KDBX 3 document carries.
        /// </param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the element has been written.</returns>
        public static async ValueTask WriteAsync(
            XmlWriter writer,
            KeePassMeta meta,
            bool base64Timestamps = false,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(writer);
            ArgumentNullException.ThrowIfNull(meta);
            cancellationToken.ThrowIfCancellationRequested();

            await writer.WriteStartElementAsync(null, "Meta", null);
            await WriteTextAsync(writer, "Generator", meta.Generator);
            await WriteOptionalTextAsync(writer, "HeaderHash", meta.HeaderHash);
            await WriteOptionalTimeAsync(writer, "SettingsChanged", meta.SettingsChanged, base64Timestamps);
            await WriteTextAsync(writer, "DatabaseName", meta.DatabaseName);
            await WriteOptionalTimeAsync(writer, "DatabaseNameChanged", meta.DatabaseNameChanged, base64Timestamps);
            await WriteTextAsync(writer, "DatabaseDescription", meta.DatabaseDescription);
            await WriteOptionalTimeAsync(writer, "DatabaseDescriptionChanged", meta.DatabaseDescriptionChanged, base64Timestamps);
            await WriteTextAsync(writer, "DefaultUserName", meta.DefaultUserName);
            await WriteOptionalTimeAsync(writer, "DefaultUserNameChanged", meta.DefaultUserNameChanged, base64Timestamps);
            await WriteTextAsync(writer, "MaintenanceHistoryDays", meta.MaintenanceHistoryDays.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "Color", meta.Color.ToString());
            await WriteOptionalTimeAsync(writer, "MasterKeyChanged", meta.MasterKeyChanged, base64Timestamps);
            await WriteTextAsync(writer, "MasterKeyChangeRec", meta.MasterKeyChangeRec.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "MasterKeyChangeForce", meta.MasterKeyChangeForce.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "MasterKeyChangeForceOnce", KdbxBoolean.FormatNullable(meta.MasterKeyChangeForceOnce));
            await WriteMemoryProtectionAsync(writer, meta.MemoryProtection);
            await WriteCustomIconsAsync(writer, meta.CustomIcons, base64Timestamps);
            await WriteTextAsync(writer, "RecycleBinEnabled", KdbxBoolean.FormatNullable(meta.RecycleBinEnabled));
            await WriteTextAsync(writer, "RecycleBinUUID", meta.RecycleBinUuid.ToBase64String());
            await WriteOptionalTimeAsync(writer, "RecycleBinChanged", meta.RecycleBinChanged, base64Timestamps);
            await WriteTextAsync(writer, "EntryTemplatesGroup", meta.EntryTemplatesGroupUuid.ToBase64String());
            await WriteOptionalTimeAsync(writer, "EntryTemplatesGroupChanged", meta.EntryTemplatesGroupChanged, base64Timestamps);
            await WriteTextAsync(writer, "HistoryMaxItems", meta.HistoryMaxItems.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "HistoryMaxSize", meta.HistoryMaxSize.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "LastSelectedGroup", meta.LastSelectedGroupUuid.ToBase64String());
            await WriteTextAsync(writer, "LastTopVisibleGroup", meta.LastTopVisibleGroupUuid.ToBase64String());
            await WriteBinariesAsync(writer, meta.LegacyBinaries);
            await WriteCustomDataAsync(writer, meta.CustomData, base64Timestamps);
            await writer.WriteEndElementAsync();
        }

        /// <summary>
        /// Reads a <c>Meta</c> element into a metadata record.
        /// </summary>
        /// <param name="reader">The reader, positioned on the <c>Meta</c> element.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The metadata that was read, with defaults for every element the document omits.</returns>
        /// <exception cref="KdbxFormatException">
        /// The reader is not on a <c>Meta</c> element, the element is not closed, a
        /// required child is missing, a value is not the form its element requires,
        /// or a child this library does not recognise is present.
        /// </exception>
        public static async ValueTask<KeePassMeta> ReadAsync(XmlReader reader, CancellationToken cancellationToken = default)
            => await ReadCoreAsync(reader, null, null, KdbxReadOptions.Default, cancellationToken);

        /// <summary>Reads metadata and records extensions that cannot be saved.</summary>
        /// <param name="reader">The metadata reader.</param>
        /// <param name="database">The owning database.</param>
        /// <param name="innerStream">The protected-value stream, if present.</param>
        /// <param name="options">The resource limits.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The parsed metadata.</returns>
        internal static ValueTask<KeePassMeta> ReadForDatabaseAsync(
            XmlReader reader,
            KeePassDatabase database,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
            => ReadCoreAsync(reader, database, innerStream, options, cancellationToken);

        /// <summary>Reads metadata with optional unknown-element handling.</summary>
        /// <param name="reader">The metadata reader.</param>
        /// <param name="database">The owning database, if available.</param>
        /// <param name="innerStream">The protected-value stream, if present.</param>
        /// <param name="options">The resource limits.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The parsed metadata.</returns>
        internal static async ValueTask<KeePassMeta> ReadCoreAsync(
            XmlReader reader,
            KeePassDatabase? database,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(reader);
            if (reader.NodeType != XmlNodeType.Element || reader.Name != "Meta")
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Expected the Meta element.");
            }

            var meta = new KeePassMeta();
            var depth = reader.Depth;
            if (reader.IsEmptyElement)
            {
                await reader.ReadAsync();
                return meta;
            }

            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth && reader.Name == "Meta")
                {
                    return meta;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                {
                    continue;
                }

                var name = reader.Name;
                if (!IsKnownChild(name))
                {
                    if (database is null)
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported Meta element.");
                    database.FormatState.RequireLosslessPreservation("An unsupported Meta element cannot be saved losslessly.");
                    await ConsumeUnknownElementAsync(reader, innerStream, cancellationToken);
                    advance = false;
                    continue;
                }

                var value = name switch
                {
                    "MemoryProtection" => null,
                    "CustomIcons" => null,
                    "Binaries" => null,
                    "CustomData" => null,
                    _ => await reader.ReadElementContentAsStringAsync(),
                };

                if (value is not null)
                {
                    advance = false;
                }

                switch (name)
                {
                    case "Generator":
                        meta.Generator = value!;
                        break;
                    case "HeaderHash":
                        meta.HeaderHash = value;
                        break;
                    case "SettingsChanged":
                        meta.SettingsChanged = ParseTime(value!);
                        break;
                    case "DatabaseName":
                        meta.DatabaseName = value!;
                        break;
                    case "DatabaseNameChanged":
                        meta.DatabaseNameChanged = ParseTime(value!);
                        break;
                    case "DatabaseDescription":
                        meta.DatabaseDescription = value!;
                        break;
                    case "DatabaseDescriptionChanged":
                        meta.DatabaseDescriptionChanged = ParseTime(value!);
                        break;
                    case "DefaultUserName":
                        meta.DefaultUserName = value!;
                        break;
                    case "DefaultUserNameChanged":
                        meta.DefaultUserNameChanged = ParseTime(value!);
                        break;
                    case "MaintenanceHistoryDays":
                        meta.MaintenanceHistoryDays = ParseInt(value!);
                        break;
                    case "Color":
                        meta.Color = KdbxColor.Parse(value!);
                        break;
                    case "MasterKeyChanged":
                        meta.MasterKeyChanged = ParseTime(value!);
                        break;
                    case "MasterKeyChangeRec":
                        meta.MasterKeyChangeRec = ParseInt(value!);
                        break;
                    case "MasterKeyChangeForce":
                        meta.MasterKeyChangeForce = ParseInt(value!);
                        break;
                    case "MasterKeyChangeForceOnce":
                        meta.MasterKeyChangeForceOnce = KdbxBoolean.ParseNullable(value!) ?? false;
                        break;
                    case "RecycleBinEnabled":
                        meta.RecycleBinEnabled = KdbxBoolean.ParseNullable(value!) ?? false;
                        break;
                    case "RecycleBinUUID":
                        meta.RecycleBinUuid = KdbxUuid.ParseBase64(value!);
                        break;
                    case "RecycleBinChanged":
                        meta.RecycleBinChanged = ParseTime(value!);
                        break;
                    case "EntryTemplatesGroup":
                        meta.EntryTemplatesGroupUuid = KdbxUuid.ParseBase64(value!);
                        break;
                    case "EntryTemplatesGroupChanged":
                        meta.EntryTemplatesGroupChanged = ParseTime(value!);
                        break;
                    case "HistoryMaxItems":
                        meta.HistoryMaxItems = ParseInt(value!);
                        break;
                    case "HistoryMaxSize":
                        meta.HistoryMaxSize = ParseLong(value!);
                        break;
                    case "LastSelectedGroup":
                        meta.LastSelectedGroupUuid = KdbxUuid.ParseBase64(value!);
                        break;
                    case "LastTopVisibleGroup":
                        meta.LastTopVisibleGroupUuid = KdbxUuid.ParseBase64(value!);
                        break;
                    case "MemoryProtection":
                        await ReadMemoryProtectionAsync(reader, meta.MemoryProtection, cancellationToken);
                        break;
                    case "CustomIcons":
                        await ReadCustomIconsAsync(reader, meta, cancellationToken);
                        break;
                    case "Binaries":
                        await ReadBinariesAsync(reader, meta, innerStream, options, cancellationToken);
                        break;
                    case "CustomData":
                        await ReadCustomDataAsync(reader, meta.CustomData, cancellationToken);
                        break;
                    default:
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, $"Unsupported Meta element: {name}.");
                }
            }

            throw new KdbxFormatException(KdbxFailureKind.Malformed, "The Meta element is not closed.");
        }

        /// <summary>
        /// Writes a <c>CustomData</c> element. A group and an entry each carry one,
        /// so this is shared between the meta codec and the tree codec.
        /// </summary>
        /// <param name="writer">The writer, positioned where the element goes.</param>
        /// <param name="customData">The items to write, in order.</param>
        /// <param name="base64Timestamps">
        /// <see langword="true"/> to write the modification time as the Base64
        /// second count KDBX 4 uses.
        /// </param>
        /// <returns>A task that completes when the element has been written.</returns>
        internal static async ValueTask WriteCustomDataAsync(XmlWriter writer, KeePassCustomData customData, bool base64Timestamps = false)
        {
            await writer.WriteStartElementAsync(null, "CustomData", null);
            foreach (var item in customData.Items)
            {
                await writer.WriteStartElementAsync(null, "Item", null);
                await WriteTextAsync(writer, "Key", item.Key);
                await WriteTextAsync(writer, "Value", item.Value);
                await WriteOptionalTimeAsync(writer, "LastModificationTime", item.LastModificationTime, base64Timestamps);
                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
        }

        /// <summary>
        /// Reads a <c>CustomData</c> element into an existing store.
        /// </summary>
        /// <param name="reader">The reader, positioned on the <c>CustomData</c> element.</param>
        /// <param name="customData">The store to read into. It is not cleared first.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <exception cref="KdbxFormatException">
        /// A child is not an <c>Item</c>, an item's child is not one of <c>Key</c>,
        /// <c>Value</c> or <c>LastModificationTime</c>, or a key or value is missing.
        /// </exception>
        /// <returns>A task that completes when the element has been read.</returns>
        internal static async ValueTask ReadCustomDataAsync(XmlReader reader, KeePassCustomData customData, CancellationToken cancellationToken)
        {
            if (reader.IsEmptyElement)
            {
                return;
            }

            var depth = reader.Depth;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    return;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                    continue;
                if (reader.Name != "Item")
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported CustomData element.");
                var itemDepth = reader.Depth;
                string? key = null;
                string? value = null;
                DateTimeOffset? modified = null;
                var advanceItem = true;
                while (advanceItem ? await reader.ReadAsync() : true)
                {
                    advanceItem = true;
                    if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == itemDepth)
                        break;
                    if (reader.NodeType != XmlNodeType.Element || reader.Depth != itemDepth + 1)
                        continue;
                    var name = reader.Name;
                    var text = await reader.ReadElementContentAsStringAsync();
                    advanceItem = false;
                    if (name == "Key")
                        key = text;
                    else if (name == "Value")
                        value = text;
                    else if (name == "LastModificationTime")
                        modified = ParseTime(text);
                    else
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported CustomData item element.");
                }

                customData.Set(key ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A custom data key is required."), value ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A custom data value is required."), modified);
            }
        }

        private static bool IsKnownChild(string name) => name is
            "Generator" or "HeaderHash" or "SettingsChanged" or "DatabaseName" or
            "DatabaseNameChanged" or "DatabaseDescription" or "DatabaseDescriptionChanged" or
            "DefaultUserName" or "DefaultUserNameChanged" or "MaintenanceHistoryDays" or
            "Color" or "MasterKeyChanged" or "MasterKeyChangeRec" or "MasterKeyChangeForce" or
            "MasterKeyChangeForceOnce" or "RecycleBinEnabled" or "RecycleBinUUID" or
            "RecycleBinChanged" or "EntryTemplatesGroup" or "EntryTemplatesGroupChanged" or
            "HistoryMaxItems" or "HistoryMaxSize" or "LastSelectedGroup" or "LastTopVisibleGroup" or
            "MemoryProtection" or "CustomIcons" or "Binaries" or "CustomData";

        private static async ValueTask ConsumeUnknownElementAsync(
            XmlReader reader,
            IKdbxInnerStream? innerStream,
            CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            var first = true;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!first && reader.Depth <= depth)
                {
                    if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                        await reader.ReadAsync();
                    return;
                }

                first = false;
                if (reader.NodeType == XmlNodeType.Element)
                {
                    var protectedAttribute = reader.GetAttribute("Protected");
                    if (protectedAttribute is not null && protectedAttribute != "True" && protectedAttribute != "False")
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid protected-value attribute.");
                    if (protectedAttribute == "True")
                    {
                        if (innerStream is null)
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "A protected value requires an inner stream.");
                        var encoded = await reader.ReadElementContentAsStringAsync();
                        var bytes = Convert.FromBase64String(encoded);
                        try
                        {
                            innerStream.Transform(bytes);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(bytes);
                        }

                        continue;
                    }
                }

                if (!await reader.ReadAsync())
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The Meta element is not closed.");
            }
        }

        private static async ValueTask WriteMemoryProtectionAsync(XmlWriter writer, KeePassMemoryProtection protection)
        {
            await writer.WriteStartElementAsync(null, "MemoryProtection", null);
            await WriteTextAsync(writer, "ProtectTitle", KdbxBoolean.FormatNullable(protection.ProtectTitle));
            await WriteTextAsync(writer, "ProtectUserName", KdbxBoolean.FormatNullable(protection.ProtectUserName));
            await WriteTextAsync(writer, "ProtectPassword", KdbxBoolean.FormatNullable(protection.ProtectPassword));
            await WriteTextAsync(writer, "ProtectURL", KdbxBoolean.FormatNullable(protection.ProtectUrl));
            await WriteTextAsync(writer, "ProtectNotes", KdbxBoolean.FormatNullable(protection.ProtectNotes));
            await writer.WriteEndElementAsync();
        }

        private static async ValueTask ReadMemoryProtectionAsync(XmlReader reader, KeePassMemoryProtection protection, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    return;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                {
                    continue;
                }

                var name = reader.Name;
                var value = KdbxBoolean.ParseNullable(await reader.ReadElementContentAsStringAsync()) ?? false;
                advance = false;
                switch (name)
                {
                    case "ProtectTitle":
                        protection.ProtectTitle = value;
                        break;
                    case "ProtectUserName":
                        protection.ProtectUserName = value;
                        break;
                    case "ProtectPassword":
                        protection.ProtectPassword = value;
                        break;
                    case "ProtectURL":
                        protection.ProtectUrl = value;
                        break;
                    case "ProtectNotes":
                        protection.ProtectNotes = value;
                        break;
                    default:
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported MemoryProtection element.");
                }

                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    return;
                }
            }
        }

        private static async ValueTask WriteCustomIconsAsync(XmlWriter writer, IReadOnlyList<KeePassCustomIcon> icons, bool base64Timestamps)
        {
            await writer.WriteStartElementAsync(null, "CustomIcons", null);
            foreach (var icon in icons)
            {
                await writer.WriteStartElementAsync(null, "Icon", null);
                await WriteTextAsync(writer, "UUID", icon.Id.ToBase64String());
                await WriteTextAsync(writer, "Data", Convert.ToBase64String(icon.Data.Span));
                await WriteOptionalTextAsync(writer, "Name", icon.Name);
                await WriteOptionalTimeAsync(writer, "LastModificationTime", icon.LastModificationTime, base64Timestamps);
                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
        }

        private static async ValueTask ReadCustomIconsAsync(XmlReader reader, KeePassMeta meta, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    return;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                    continue;
                if (reader.Name != "Icon")
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported CustomIcons element.");
                var icon = await ReadIconAsync(reader, cancellationToken);
                meta.AddCustomIcon(icon.id, icon.data, icon.name, icon.lastModificationTime);
            }
        }

        private static async ValueTask<(KdbxUuid id, byte[] data, string? name, DateTimeOffset? lastModificationTime)> ReadIconAsync(XmlReader reader, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            KdbxUuid? id = null;
            byte[]? data = null;
            string? name = null;
            DateTimeOffset? modified = null;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    break;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                    continue;
                var elementName = reader.Name;
                var value = await reader.ReadElementContentAsStringAsync();
                advance = false;
                switch (elementName)
                {
                    case "UUID":
                        id = KdbxUuid.ParseBase64(value);
                        break;
                    case "Data":
                        data = Convert.FromBase64String(value);
                        break;
                    case "Name":
                        name = value;
                        break;
                    case "LastModificationTime":
                        modified = ParseTime(value);
                        break;
                    default:
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported Icon element.");
                }
            }

            return (id ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A custom icon UUID is required."), data ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Custom icon data is required."), name, modified);
        }

        private static async ValueTask WriteBinariesAsync(XmlWriter writer, IReadOnlyList<ReadOnlyMemory<byte>> binaries)
        {
            await writer.WriteStartElementAsync(null, "Binaries", null);
            for (var index = 0; index < binaries.Count; index++)
            {
                await writer.WriteStartElementAsync(null, "Binary", null);
                await writer.WriteAttributeStringAsync(null, "ID", null, index.ToString(CultureInfo.InvariantCulture));
                await writer.WriteAttributeStringAsync(null, "Compressed", null, "False");
                await writer.WriteStringAsync(Convert.ToBase64String(binaries[index].Span));
                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
        }

        private static async ValueTask ReadBinariesAsync(
            XmlReader reader,
            KeePassMeta meta,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            if (reader.IsEmptyElement)
                return;

            // Matches neotales-keepass 0.0.0-alpha.6's default max_binary_records.
            const int maxBinaryRecords = 1 << 20;
            var depth = reader.Depth;
            var advance = true;
            var binaries = new SortedDictionary<int, (byte[] data, bool isProtected)>(
                Comparer<int>.Create(static (left, right) => unchecked((uint)left).CompareTo(unchecked((uint)right))));
            long total = meta.LegacyBinaries.Sum(static binary => (long)binary.Length);
            try
            {
                while (advance ? await reader.ReadAsync() : true)
                {
                    advance = true;
                    cancellationToken.ThrowIfCancellationRequested();
                    if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    {
                        foreach (var (binaryId, binary) in binaries)
                        {
                            meta.AddLegacyBinary(binary.data, binary.isProtected, binaryId);
                        }

                        return;
                    }

                    if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                        continue;
                    if (reader.Name != "Binary")
                        throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported Binaries element.");
                    if (meta.LegacyBinaries.Count + binaries.Count >= maxBinaryRecords)
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The legacy binary count exceeds the configured limit.");
                    if (!uint.TryParse(reader.GetAttribute("ID"), NumberStyles.None, CultureInfo.InvariantCulture, out var unsignedId))
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary ID.");
                    var id = unchecked((int)unsignedId);

                    // Cross-element duplicates would overwrite an earlier ID mapping and
                    // silently redirect its references, so reject them as well.
                    if (binaries.ContainsKey(id) || meta.LegacyBinaryIds.ContainsKey(id))
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid or duplicate legacy binary ID.");

                    var compressed = ParseBinaryAttribute(reader.GetAttribute("Compressed"));
                    var isProtected = ParseBinaryAttribute(reader.GetAttribute("Protected"));
                    var text = await reader.ReadElementContentAsStringAsync();
                    advance = false;
                    var limit = (int)Math.Min(Math.Min(options.MaxAttachmentBytes, options.MaxDecompressedBytes), options.MaxTotalBinaryBytes - total);
                    var inputLimit = compressed ? options.MaxXmlBytes : limit;
                    var encodedCharacters = text.Count(static character => character is not (' ' or '\t' or '\r' or '\n'));
                    if (encodedCharacters > 4L * ((inputLimit + 2L) / 3L))
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "Legacy binary input exceeds the configured limit.");
                    byte[]? data = null;
                    try
                    {
                        try
                        {
                            data = Convert.FromBase64String(text);
                        }
                        catch (FormatException)
                        {
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary encoding.");
                        }

                        if (isProtected)
                        {
                            if (innerStream is null)
                                throw new KdbxFormatException(KdbxFailureKind.Malformed, "A protected binary requires an inner stream.");
                            innerStream.Transform(data);
                        }

                        if (compressed)
                        {
                            var expanded = await KdbxLegacyGzip.DecompressAsync(data, limit, cancellationToken);
                            CryptographicOperations.ZeroMemory(data);
                            data = expanded;
                        }

                        if (data.Length > limit)
                            throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "Legacy binary bytes exceed the configured limit.");
                        total += data.Length;
                        binaries.Add(id, (data, isProtected));
                        data = null;
                    }
                    finally
                    {
                        if (data is not null)
                            CryptographicOperations.ZeroMemory(data);
                    }
                }

                throw new KdbxFormatException(KdbxFailureKind.Malformed, "The legacy binaries element is not closed.");
            }
            finally
            {
                foreach (var binary in binaries.Values)
                    CryptographicOperations.ZeroMemory(binary.data);
            }
        }

        private static bool ParseBinaryAttribute(string? value) => value switch
        {
            null or "False" or "false" or "0" => false,
            "True" or "true" or "1" => true,
            _ => throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid legacy binary attribute."),
        };

        private static ValueTask WriteTextAsync(XmlWriter writer, string name, string value)
        {
            return new ValueTask(writer.WriteElementStringAsync(null, name, null, value));
        }

        private static ValueTask WriteOptionalTextAsync(XmlWriter writer, string name, string? value)
        {
            return value is null ? ValueTask.CompletedTask : WriteTextAsync(writer, name, value);
        }

        private static ValueTask WriteOptionalTimeAsync(XmlWriter writer, string name, DateTimeOffset? value, bool base64Timestamps)
        {
            return value is null
                ? ValueTask.CompletedTask
                : WriteTextAsync(writer, name, KdbxXmlTime.Format(value.Value, base64Timestamps));
        }

        private static DateTimeOffset ParseTime(string value)
        {
            return KdbxXmlTime.Parse(value);
        }

        private static int ParseInt(string value)
        {
            if (!int.TryParse(value, CultureInfo.InvariantCulture, out var result))
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX XML integer.");
            return result;
        }

        private static long ParseLong(string value)
        {
            if (!long.TryParse(value, CultureInfo.InvariantCulture, out var result))
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX XML integer.");
            return result;
        }
    }
}
