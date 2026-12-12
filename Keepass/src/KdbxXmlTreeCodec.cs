using System.Globalization;
using System.Xml;

namespace Neotales.KeePass
{

    /// <summary>
    /// Reads and writes the <c>Root</c> element of a KDBX XML document: the group
    /// tree, the entries, the fields, the history, the auto-type settings, the
    /// attachments and the deleted-object list.
    /// </summary>
    /// <remarks>
    /// A KDBX document refers to a protected binary by its index in the inner
    /// header's pool, and the pool arrives before the document. So the reference is
    /// what a reader sees first, and
    /// <see cref="ResolveAttachmentReferences(KeePassDatabase)"/> is the pass that
    /// turns it into the record it names, after the whole document has been read.
    /// </remarks>
    public static class KdbxXmlTreeCodec
    {
        /// <summary>
        /// Resolves every attachment reference in a database against its binary pool.
        /// </summary>
        /// <param name="database">The database whose references are resolved.</param>
        /// <exception cref="ArgumentNullException"><paramref name="database"/> is <see langword="null"/>.</exception>
        public static void ResolveAttachmentReferences(KeePassDatabase database)
        {
            ArgumentNullException.ThrowIfNull(database);
            ResolveAttachmentReferences(database.Root, database.BinaryPool, null);
        }

        /// <summary>
        /// Reads the <c>Root</c> element into a database.
        /// </summary>
        /// <param name="reader">The reader, positioned on the <c>Root</c> element.</param>
        /// <param name="database">The database to read into. Its root group's children are added to.</param>
        /// <param name="innerStream">
        /// The inner random stream, which a KDBX 3 document needs to transform its
        /// protected field values, or <see langword="null"/> for a KDBX 4 document
        /// whose values arrive already transformed.
        /// </param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <exception cref="KdbxFormatException">
        /// The reader is not on a <c>Root</c> element, a child is neither
        /// <c>Group</c> nor <c>DeletedObjects</c>, or a required element is missing.
        /// </exception>
        /// <returns>A task that completes when the element has been read.</returns>
        public static ValueTask ReadRootAsync(
            XmlReader reader,
            KeePassDatabase database,
            IKdbxInnerStream? innerStream = null,
            CancellationToken cancellationToken = default)
            => ReadRootAsync(reader, database, innerStream, KdbxReadOptions.Default, cancellationToken);

        /// <summary>
        /// Writes a database's <c>Root</c> element.
        /// </summary>
        /// <param name="writer">The writer, positioned where the element goes.</param>
        /// <param name="database">The database to write.</param>
        /// <param name="innerStream">
        /// The inner random stream, which a KDBX 3 document needs to transform its
        /// protected field values, or <see langword="null"/> for a KDBX 4 document.
        /// </param>
        /// <param name="base64Timestamps">
        /// <see langword="true"/> to write timestamps as the Base64 second count
        /// KDBX 4 uses.
        /// </param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <exception cref="KdbxFormatException">
        /// An entry holds an attachment whose reference does not resolve against the
        /// database's binary pool.
        /// </exception>
        /// <returns>A task that completes when the element has been written.</returns>
        public static async ValueTask WriteRootAsync(
            XmlWriter writer,
            KeePassDatabase database,
            IKdbxInnerStream? innerStream = null,
            bool base64Timestamps = false,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(writer);
            ArgumentNullException.ThrowIfNull(database);
            cancellationToken.ThrowIfCancellationRequested();
            PrepareAttachmentReferences(database);

            await writer.WriteStartElementAsync(null, "Root", null);
            await WriteGroupAsync(writer, database.Root, innerStream, base64Timestamps, cancellationToken);
            await writer.WriteStartElementAsync(null, "DeletedObjects", null);
            foreach (var deleted in database.DeletedObjects)
            {
                await writer.WriteStartElementAsync(null, "DeletedObject", null);
                await WriteTextAsync(writer, "UUID", deleted.Id.ToBase64String());
                await WriteTextAsync(writer, "DeletionTime", FormatTime(deleted.DeletionTime, base64Timestamps));
                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
            await writer.WriteEndElementAsync();
        }

        /// <summary>
        /// Writes a <c>Group</c> element and everything beneath it.
        /// </summary>
        /// <param name="writer">The writer, positioned where the element goes.</param>
        /// <param name="group">The group to write.</param>
        /// <param name="innerStream">
        /// The inner random stream a KDBX 3 document needs to transform its protected
        /// field values, or <see langword="null"/> for a KDBX 4 document.
        /// </param>
        /// <param name="base64Timestamps">
        /// <see langword="true"/> to write timestamps as the Base64 second count
        /// KDBX 4 uses.
        /// </param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the element has been written.</returns>
        public static async ValueTask WriteGroupAsync(
            XmlWriter writer,
            KeePassGroup group,
            IKdbxInnerStream? innerStream = null,
            bool base64Timestamps = false,
            CancellationToken cancellationToken = default)
        {
            await writer.WriteStartElementAsync(null, "Group", null);
            await WriteTextAsync(writer, "UUID", group.Id.ToBase64String());
            await WriteTextAsync(writer, "Name", group.Name);
            await WriteTextAsync(writer, "Notes", group.Notes);
            await WriteTextAsync(writer, "IconID", group.IconId.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "CustomIconUUID", group.CustomIconId.ToBase64String());
            await WriteTimesAsync(writer, group.Times, base64Timestamps);
            await WriteTextAsync(writer, "IsExpanded", FormatBoolean(group.IsExpanded));
            await WriteTextAsync(writer, "DefaultAutoTypeSequence", group.DefaultAutoTypeSequence);
            await WriteTextAsync(writer, "EnableAutoType", KdbxBoolean.FormatNullable(group.EnableAutoType));
            await WriteTextAsync(writer, "EnableSearching", KdbxBoolean.FormatNullable(group.EnableSearching));
            await WriteTextAsync(writer, "LastTopVisibleEntry", group.LastTopVisibleEntryId.ToBase64String());
            await WriteTextAsync(writer, "PreviousParentGroup", group.PreviousParentGroupId.ToBase64String());
            await WriteTextAsync(writer, "Tags", KdbxTags.Format(group.Tags));
            await KdbxXmlMetaCodec.WriteCustomDataAsync(writer, group.CustomData, base64Timestamps);

            foreach (var entry in group.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await WriteEntryAsync(writer, entry, innerStream, base64Timestamps, cancellationToken);
            }

            foreach (var child in group.Groups)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await WriteGroupAsync(writer, child, innerStream, base64Timestamps, cancellationToken);
            }

            await writer.WriteEndElementAsync();
        }

        /// <summary>
        /// Writes an <c>Entry</c> element, its fields, its history and its
        /// attachments.
        /// </summary>
        /// <param name="writer">The writer, positioned where the element goes.</param>
        /// <param name="entry">The entry to write.</param>
        /// <param name="innerStream">
        /// The inner random stream a KDBX 3 document needs to transform its protected
        /// field values, or <see langword="null"/> for a KDBX 4 document.
        /// </param>
        /// <param name="base64Timestamps">
        /// <see langword="true"/> to write timestamps as the Base64 second count
        /// KDBX 4 uses.
        /// </param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the element has been written.</returns>
        public static async ValueTask WriteEntryAsync(
            XmlWriter writer,
            KeePassEntry entry,
            IKdbxInnerStream? innerStream = null,
            bool base64Timestamps = false,
            CancellationToken cancellationToken = default)
        {
            await writer.WriteStartElementAsync(null, "Entry", null);
            await WriteTextAsync(writer, "UUID", entry.Id.ToBase64String());
            await WriteTextAsync(writer, "IconID", entry.IconId.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "CustomIconUUID", entry.CustomIconId.ToBase64String());
            await WriteTextAsync(writer, "ForegroundColor", entry.ForegroundColor.ToString());
            await WriteTextAsync(writer, "BackgroundColor", entry.BackgroundColor.ToString());
            await WriteTextAsync(writer, "OverrideURL", entry.OverrideUrl);
            await WriteTextAsync(writer, "QualityCheck", FormatBoolean(entry.QualityCheck));
            await WriteTextAsync(writer, "Tags", KdbxTags.Format(entry.Tags));
            await WriteTextAsync(writer, "PreviousParentGroup", entry.PreviousParentGroupId.ToBase64String());
            await WriteTimesAsync(writer, entry.Times, base64Timestamps);

            foreach (var field in entry.Fields)
            {
                await writer.WriteStartElementAsync(null, "String", null);
                await WriteTextAsync(writer, "Key", field.Key);
                await writer.WriteStartElementAsync(null, "Value", null);
                if (field.Value.IsProtected)
                {
                    if (innerStream is null)
                        throw new InvalidOperationException("A protected value requires an inner stream.");
                    await writer.WriteAttributeStringAsync(null, "Protected", null, "True");
                    var bytes = System.Text.Encoding.UTF8.GetBytes(field.Value.RevealText());
                    innerStream.Transform(bytes);
                    await writer.WriteStringAsync(Convert.ToBase64String(bytes));
                }
                else
                {
                    await writer.WriteStringAsync(field.Value.RevealText());
                }

                await writer.WriteEndElementAsync();
                await writer.WriteEndElementAsync();
            }

            foreach (var attachment in entry.Attachments)
            {
                if (attachment.BinaryReference is null)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "An attachment requires a binary pool reference.");
                }

                await writer.WriteStartElementAsync(null, "Binary", null);
                await WriteTextAsync(writer, "Key", attachment.Name);
                await writer.WriteStartElementAsync(null, "Value", null);
                await writer.WriteAttributeStringAsync(
                    null,
                    "Ref",
                    null,
                    attachment.BinaryReference.Value.ToString(CultureInfo.InvariantCulture));
                await writer.WriteEndElementAsync();
                await writer.WriteEndElementAsync();
            }

            await WriteAutoTypeAsync(writer, entry.AutoType);
            await KdbxXmlMetaCodec.WriteCustomDataAsync(writer, entry.CustomData, base64Timestamps);
            if (entry.History.Count > 0)
            {
                await writer.WriteStartElementAsync(null, "History", null);
                foreach (var snapshot in entry.History)
                {
                    await WriteEntryAsync(writer, snapshot, innerStream, base64Timestamps, cancellationToken);
                }

                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
        }

        /// <summary>Reads a root with explicit resource limits.</summary>
        /// <param name="reader">The XML reader.</param>
        /// <param name="database">The destination database.</param>
        /// <param name="innerStream">The protected-value stream.</param>
        /// <param name="options">The read limits.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>A task for the read.</returns>
        internal static async ValueTask ReadRootAsync(
            XmlReader reader,
            KeePassDatabase database,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(reader);
            ArgumentNullException.ThrowIfNull(database);
            if (reader.NodeType != XmlNodeType.Element || reader.Name != "Root")
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Expected the Root element.");
            var depth = reader.Depth;
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    return;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                    continue;
                if (reader.Name == "Group")
                {
                    await ReadGroupAsync(reader, database.Root, innerStream, options, cancellationToken);
                    continue;
                }

                if (reader.Name == "DeletedObjects")
                {
                    await ReadDeletedObjectsAsync(reader, database, cancellationToken);
                    continue;
                }

                throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported Root element.");
            }
        }

        /// <summary>Validates and resolves attachment references before writing.</summary>
        /// <param name="database">The database and its ordered binary pool.</param>
        internal static void PrepareAttachmentReferences(KeePassDatabase database)
        {
            var pending = new List<(KeePassAttachment attachment, int index)>();
            ValidateGroupAttachments(database.Root, database.BinaryPool, pending);
            foreach (var (attachment, index) in pending)
                attachment.BinaryReference = index;
        }

        /// <summary>Resolves KDBX 3 attachment IDs against the legacy pool map.</summary>
        /// <param name="database">The database being loaded.</param>
        internal static void ResolveLegacyAttachmentReferences(KeePassDatabase database)
            => ResolveAttachmentReferences(database.Root, database.BinaryPool, database.Meta.LegacyBinaryIds);

        private static void ValidateGroupAttachments(KeePassGroup group, KeePassBinaryPool pool, List<(KeePassAttachment attachment, int index)> pending)
        {
            foreach (var entry in group.Entries)
                ValidateEntryAttachments(entry, pool, pending);
            foreach (var child in group.Groups)
                ValidateGroupAttachments(child, pool, pending);
        }

        private static void ValidateEntryAttachments(KeePassEntry entry, KeePassBinaryPool pool, List<(KeePassAttachment attachment, int index)> pending)
        {
            foreach (var attachment in entry.Attachments)
            {
                if (attachment.BinaryReference is int reference)
                {
                    if ((uint)reference >= (uint)pool.Records.Count ||
                        (attachment.Binary is not null && !ReferenceEquals(attachment.Binary, pool.Records[reference])))
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "An attachment references an invalid binary pool record.");
                    }

                    continue;
                }

                var index = -1;
                for (var i = 0; i < pool.Records.Count; i++)
                {
                    if (ReferenceEquals(attachment.Binary, pool.Records[i]))
                    {
                        index = i;
                        break;
                    }
                }

                if (index < 0)
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "An attachment is not in the binary pool.");
                pending.Add((attachment, index));
            }

            foreach (var history in entry.History)
                ValidateEntryAttachments(history, pool, pending);
        }

        private static async ValueTask ReadGroupAsync(
            XmlReader reader,
            KeePassGroup group,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            CheckRecursiveDepth(reader, options);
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
                switch (name)
                {
                    case "Group":
                        var child = new KeePassGroup("Group");
                        await ReadGroupAsync(reader, child, innerStream, options, cancellationToken);
                        group.Add(child);
                        break;
                    case "Entry":
                        var entry = new KeePassEntry();
                        await ReadEntryAsync(reader, entry, innerStream, options, cancellationToken);
                        group.Add(entry);
                        break;
                    case "UUID":
                        group.Id = KdbxUuid.ParseBase64(await reader.ReadElementContentAsStringAsync());
                        advance = false;
                        break;
                    case "Name":
                        group.Name = await reader.ReadElementContentAsStringAsync();
                        advance = false;
                        break;
                    case "Notes":
                        group.Notes = await reader.ReadElementContentAsStringAsync();
                        advance = false;
                        break;
                    case "IconID":
                        group.IconId = int.Parse(await reader.ReadElementContentAsStringAsync(), CultureInfo.InvariantCulture);
                        advance = false;
                        break;
                    case "CustomIconUUID":
                        group.CustomIconId = KdbxUuid.ParseBase64(await reader.ReadElementContentAsStringAsync());
                        advance = false;
                        break;
                    case "Tags":
                        group.Tags.Clear();
                        foreach (var tag in KdbxTags.Parse(await reader.ReadElementContentAsStringAsync()))
                            group.Tags.Add(tag);
                        advance = false;
                        break;
                    case "Times":
                        await ReadTimesAsync(reader, group.Times, cancellationToken);
                        break;
                    case "CustomData":
                        await KdbxXmlMetaCodec.ReadCustomDataAsync(reader, group.CustomData, cancellationToken);
                        break;
                    default:
                        await SkipElementAsync(reader);
                        advance = false;
                        break;
                }
            }
        }

        private static void ResolveAttachmentReferences(KeePassGroup group, KeePassBinaryPool binaryPool, IReadOnlyDictionary<int, int>? legacyIds)
        {
            foreach (var entry in group.Entries)
            {
                ResolveEntryAttachments(entry, binaryPool, legacyIds);
            }

            foreach (var child in group.Groups)
            {
                ResolveAttachmentReferences(child, binaryPool, legacyIds);
            }
        }

        private static void ResolveEntryAttachments(KeePassEntry entry, KeePassBinaryPool binaryPool, IReadOnlyDictionary<int, int>? legacyIds)
        {
            foreach (var attachment in entry.Attachments)
            {
                if (attachment.BinaryReference is not int reference)
                    continue;
                if (legacyIds is not null && !legacyIds.TryGetValue(reference, out reference))
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The legacy binary reference is missing.");
                if ((uint)reference >= (uint)binaryPool.Records.Count)
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "The binary reference is outside the binary pool.");
                attachment.Binary = binaryPool.Records[reference];
                if (legacyIds is not null)
                    attachment.BinaryReference = reference;
            }

            foreach (var history in entry.History)
                ResolveEntryAttachments(history, binaryPool, legacyIds);
        }

        private static async ValueTask ReadEntryAsync(
            XmlReader reader,
            KeePassEntry entry,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            CheckRecursiveDepth(reader, options);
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

                switch (reader.Name)
                {
                    case "UUID":
                        entry.Id = KdbxUuid.ParseBase64(await reader.ReadElementContentAsStringAsync());
                        advance = false;
                        break;
                    case "String":
                        await ReadStringAsync(reader, entry, innerStream, cancellationToken);
                        break;
                    case "Binary":
                        await ReadBinaryReferenceAsync(reader, entry, cancellationToken);
                        break;
                    case "History":
                        await ReadHistoryAsync(reader, entry, innerStream, options, cancellationToken);
                        break;
                    case "IconID":
                        entry.IconId = int.Parse(await reader.ReadElementContentAsStringAsync(), CultureInfo.InvariantCulture);
                        advance = false;
                        break;
                    case "ForegroundColor":
                        entry.ForegroundColor = KdbxColor.Parse(await reader.ReadElementContentAsStringAsync());
                        advance = false;
                        break;
                    case "BackgroundColor":
                        entry.BackgroundColor = KdbxColor.Parse(await reader.ReadElementContentAsStringAsync());
                        advance = false;
                        break;
                    case "OverrideURL":
                        entry.OverrideUrl = await reader.ReadElementContentAsStringAsync();
                        advance = false;
                        break;
                    case "Tags":
                        entry.Tags.Clear();
                        foreach (var tag in KdbxTags.Parse(await reader.ReadElementContentAsStringAsync()))
                            entry.Tags.Add(tag);
                        advance = false;
                        break;
                    case "Times":
                        await ReadTimesAsync(reader, entry.Times, cancellationToken);
                        break;
                    case "CustomData":
                        await KdbxXmlMetaCodec.ReadCustomDataAsync(reader, entry.CustomData, cancellationToken);
                        break;
                    case "AutoType":
                        await ReadAutoTypeAsync(reader, entry.AutoType, cancellationToken);
                        break;
                    default:
                        await SkipElementAsync(reader);
                        advance = false;
                        break;
                }
            }
        }

        private static async ValueTask ReadStringAsync(
            XmlReader reader,
            KeePassEntry entry,
            IKdbxInnerStream? innerStream,
            CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            string? key = null;
            ProtectedValue? value = null;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    entry.Set(
                        key ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A String key is required."),
                        value ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A String value is required."));
                    return;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                {
                    continue;
                }

                var name = reader.Name;
                var isProtected = name == "Value" && reader.GetAttribute("Protected") == "True";
                var text = await reader.ReadElementContentAsStringAsync();
                advance = false;
                if (name == "Key")
                {
                    key = text;
                }
                else if (name == "Value")
                {
                    if (isProtected)
                    {
                        if (innerStream is null)
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "A protected value requires an inner stream.");
                        var bytes = Convert.FromBase64String(text);
                        innerStream.Transform(bytes);
                        value = ProtectedValue.FromBytes(bytes, true);
                    }
                    else
                    {
                        value = ProtectedValue.FromText(text);
                    }
                }
                else
                {
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported String element.");
                }
            }
        }

        private static async ValueTask ReadHistoryAsync(
            XmlReader reader,
            KeePassEntry entry,
            IKdbxInnerStream? innerStream,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    return;
                }

                if (reader.NodeType == XmlNodeType.Element && reader.Depth == depth + 1 && reader.Name == "Entry")
                {
                    var snapshot = new KeePassEntry { Id = entry.Id };
                    await ReadEntryAsync(reader, snapshot, innerStream, options, cancellationToken);
                    entry.AddHistorySnapshot(snapshot);
                }
            }
        }

        private static async ValueTask ReadBinaryReferenceAsync(XmlReader reader, KeePassEntry entry, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            string? key = null;
            int? reference = null;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    var id = reference ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A binary reference is required.");

                    // Preserve all 32 ID bits until legacy IDs are mapped to pool indices.
                    // Public attachment constructors accept only nonnegative indices.
                    var attachment = entry.AddAttachmentReference(
                        key ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "A binary key is required."),
                        id < 0 ? 0 : id);
                    attachment.BinaryReference = id;
                    return;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                {
                    continue;
                }

                if (reader.Name == "Key")
                {
                    key = await reader.ReadElementContentAsStringAsync();
                    advance = false;
                    continue;
                }

                if (reader.Name == "Value")
                {
                    if (!uint.TryParse(reader.GetAttribute("Ref"), NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                    {
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid binary reference.");
                    }

                    reference = unchecked((int)value);
                    await SkipElementAsync(reader);
                    advance = false;
                }
            }
        }

        private static async ValueTask ReadDeletedObjectsAsync(XmlReader reader, KeePassDatabase database, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            if (reader.IsEmptyElement)
                return;
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    return;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1 || reader.Name != "DeletedObject")
                    continue;
                var objectDepth = reader.Depth;
                KdbxUuid? id = null;
                DateTimeOffset? deletionTime = null;
                var advance = true;
                while (advance ? await reader.ReadAsync() : true)
                {
                    advance = true;
                    if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == objectDepth)
                        break;
                    if (reader.NodeType != XmlNodeType.Element || reader.Depth != objectDepth + 1)
                        continue;
                    var name = reader.Name;
                    var value = await reader.ReadElementContentAsStringAsync();
                    advance = false;
                    if (name == "UUID")
                        id = KdbxUuid.ParseBase64(value);
                    else if (name == "DeletionTime")
                        deletionTime = KdbxXmlTime.Parse(value);
                }

                database.AddDeletedObject(id ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Deleted object UUID is required."), deletionTime ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Deleted object time is required."));
            }
        }

        private static async ValueTask ReadTimesAsync(XmlReader reader, KeePassTimes times, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            if (reader.IsEmptyElement)
                return;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                    return;
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                    continue;
                var name = reader.Name;
                var value = await reader.ReadElementContentAsStringAsync();
                advance = false;
                switch (name)
                {
                    case "LastModificationTime":
                        times.LastModificationTime = KdbxXmlTime.Parse(value);
                        break;
                    case "CreationTime":
                        times.CreationTime = KdbxXmlTime.Parse(value);
                        break;
                    case "LastAccessTime":
                        times.LastAccessTime = KdbxXmlTime.Parse(value);
                        break;
                    case "ExpiryTime":
                        times.ExpiryTime = KdbxXmlTime.Parse(value);
                        break;
                    case "Expires":
                        times.Expires = KdbxBoolean.ParseNullable(value) ?? false;
                        break;
                    case "UsageCount":
                        times.UsageCount = ulong.Parse(value, CultureInfo.InvariantCulture);
                        break;
                    case "LocationChanged":
                        times.LocationChanged = KdbxXmlTime.Parse(value);
                        break;
                }
            }
        }

        private static async ValueTask ReadAutoTypeAsync(XmlReader reader, KeePassAutoType autoType, CancellationToken cancellationToken)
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

                if (reader.Name == "Association")
                {
                    await ReadAutoTypeAssociationAsync(reader, autoType, cancellationToken);
                    continue;
                }

                var name = reader.Name;
                var value = await reader.ReadElementContentAsStringAsync();
                advance = false;
                if (name == "Enabled")
                {
                    autoType.Enabled = KdbxBoolean.ParseNullable(value) ?? false;
                }
                else if (name == "DataTransferObfuscation")
                {
                    autoType.DataTransferObfuscation = int.Parse(value, CultureInfo.InvariantCulture);
                }
                else if (name == "DefaultSequence")
                {
                    autoType.DefaultSequence = value;
                }
            }
        }

        private static async ValueTask ReadAutoTypeAssociationAsync(XmlReader reader, KeePassAutoType autoType, CancellationToken cancellationToken)
        {
            var depth = reader.Depth;
            string? window = null;
            string? sequence = null;
            var advance = true;
            while (advance ? await reader.ReadAsync() : true)
            {
                advance = true;
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
                {
                    autoType.AddAssociation(
                        window ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Auto-type window is required."),
                        sequence ?? throw new KdbxFormatException(KdbxFailureKind.Malformed, "Auto-type sequence is required."));
                    return;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != depth + 1)
                {
                    continue;
                }

                var name = reader.Name;
                var value = await reader.ReadElementContentAsStringAsync();
                advance = false;
                if (name == "Window")
                {
                    window = value;
                }
                else if (name == "KeystrokeSequence")
                {
                    sequence = value;
                }
            }
        }

        private static async ValueTask SkipElementAsync(XmlReader reader)
        {
            if (reader.IsEmptyElement)
            {
                await reader.ReadAsync();
                return;
            }

            await reader.SkipAsync();
        }

        private static void CheckRecursiveDepth(XmlReader reader, KdbxReadOptions options)
        {
            // Group recursion and Entry -> History -> Entry are the only recursive
            // reads. Leaf content is not recursive. Unknown subtrees are consumed
            // iteratively or skipped by XmlReader; MaxXmlBytes bounds their size.
            if (reader.Depth >= options.MaxXmlDepth)
                throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The XML recursion depth exceeds the configured limit.");
        }

        private static async ValueTask WriteTimesAsync(XmlWriter writer, KeePassTimes times, bool base64Timestamps)
        {
            await writer.WriteStartElementAsync(null, "Times", null);
            await WriteOptionalTimeAsync(writer, "LastModificationTime", times.LastModificationTime, base64Timestamps);
            await WriteOptionalTimeAsync(writer, "CreationTime", times.CreationTime, base64Timestamps);
            await WriteOptionalTimeAsync(writer, "LastAccessTime", times.LastAccessTime, base64Timestamps);
            await WriteOptionalTimeAsync(writer, "ExpiryTime", times.ExpiryTime, base64Timestamps);
            await WriteTextAsync(writer, "Expires", FormatBoolean(times.Expires));
            await WriteTextAsync(writer, "UsageCount", times.UsageCount.ToString(CultureInfo.InvariantCulture));
            await WriteOptionalTimeAsync(writer, "LocationChanged", times.LocationChanged, base64Timestamps);
            await writer.WriteEndElementAsync();
        }

        private static async ValueTask WriteAutoTypeAsync(XmlWriter writer, KeePassAutoType autoType)
        {
            await writer.WriteStartElementAsync(null, "AutoType", null);
            await WriteTextAsync(writer, "Enabled", FormatBoolean(autoType.Enabled));
            await WriteTextAsync(writer, "DataTransferObfuscation", autoType.DataTransferObfuscation.ToString(CultureInfo.InvariantCulture));
            await WriteTextAsync(writer, "DefaultSequence", autoType.DefaultSequence);
            foreach (var association in autoType.Associations)
            {
                await writer.WriteStartElementAsync(null, "Association", null);
                await WriteTextAsync(writer, "Window", association.Window);
                await WriteTextAsync(writer, "KeystrokeSequence", association.KeystrokeSequence);
                await writer.WriteEndElementAsync();
            }

            await writer.WriteEndElementAsync();
        }

        private static ValueTask WriteTextAsync(XmlWriter writer, string name, string value)
        {
            return new ValueTask(writer.WriteElementStringAsync(null, name, null, value));
        }

        private static ValueTask WriteOptionalTimeAsync(XmlWriter writer, string name, DateTimeOffset? value, bool base64Timestamps)
        {
            return value is null
                ? ValueTask.CompletedTask
                : WriteTextAsync(writer, name, FormatTime(value.Value, base64Timestamps));
        }

        private static string FormatBoolean(bool value)
        {
            return value ? "True" : "False";
        }

        private static string FormatTime(DateTimeOffset value, bool base64Timestamps)
        {
            return KdbxXmlTime.Format(value, base64Timestamps);
        }
    }
}
