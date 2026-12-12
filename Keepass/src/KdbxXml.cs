using System.Text;
using System.Xml;
using System.Xml.Schema;

namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX XML document: a database's metadata and entry tree, without the
    /// binary container around it.
    /// </summary>
    /// <remarks>
    /// Every KDBX payload, from KDBX 3.1 through KDBX 4.1, carries its entries as an
    /// XML document behind the encrypted and compressed layer. This type reads and
    /// writes that document on its own, which is what makes a KeePass XML import
    /// possible and what lets a caller inspect a document before committing to
    /// opening a database.
    /// <para>
    /// The readers here refuse a DTD and resolve nothing: a KDBX document is
    /// untrusted input, and an external entity in one is an attack rather than a
    /// feature.
    /// </para>
    /// </remarks>
    public static class KdbxXml
    {
        /// <summary>
        /// Writes a database's metadata and entry tree as a KeePass XML document.
        /// </summary>
        /// <param name="database">The database to write.</param>
        /// <param name="destination">Where the document is written.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database holds an extension or a value this library did not read, so
        /// writing it would lose data.
        /// </exception>
        /// <returns>A task that completes when the document has been written.</returns>
        public static async Task ExportAsync(KeePassDatabase database, Stream destination, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(database);
            ArgumentNullException.ThrowIfNull(destination);
            if (!destination.CanWrite)
            {
                throw new ArgumentException("The destination stream is not writable.", nameof(destination));
            }

            if (!database.FormatState.CanSaveLosslessly)
            {
                throw new KdbxFormatException(
                    KdbxFailureKind.Unsupported,
                    "The KDBX document contains data that cannot be exported losslessly.");
            }

            KdbxXmlTreeCodec.PrepareAttachmentReferences(database);
            await using var writer = CreateWriter(destination);
            await writer.WriteStartDocumentAsync();
            await writer.WriteStartElementAsync(null, "KeePassFile", null);
            await KdbxXmlMetaCodec.WriteAsync(writer, database.Meta, cancellationToken: cancellationToken);
            await KdbxXmlTreeCodec.WriteRootAsync(writer, database, cancellationToken: cancellationToken);
            await writer.WriteEndElementAsync();
            await writer.WriteEndDocumentAsync();
            await writer.FlushAsync();
        }

        /// <summary>
        /// Reads a KeePass XML document into a database.
        /// </summary>
        /// <param name="source">The document.</param>
        /// <param name="options">
        /// The limits the document is read under, or <see langword="null"/> for
        /// <see cref="KdbxReadOptions.Default"/>.
        /// </param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>
        /// The database the document describes. It has no inner random stream, so a
        /// binary pool it carries is empty and any protected value in it is
        /// unprotectable on a subsequent write.
        /// </returns>
        /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The root element is not <c>KeePassFile</c>, a child of it is neither
        /// <c>Meta</c> nor <c>Root</c>, or a required element is missing.
        /// </exception>
        public static async Task<KeePassDatabase> ImportAsync(Stream source, KdbxReadOptions? options = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            if (!source.CanRead)
            {
                throw new ArgumentException("The source stream is not readable.", nameof(source));
            }

            var effectiveOptions = options ?? KdbxReadOptions.Default;
            using var reader = CreateReader(source, effectiveOptions);
            var database = new KeePassDatabase();
            await MoveToRootAsync(reader, "KeePassFile", cancellationToken);
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType != XmlNodeType.Element || reader.Depth != 1)
                {
                    continue;
                }

                if (reader.Name == "Meta")
                {
                    database.Meta = await KdbxXmlMetaCodec.ReadForDatabaseAsync(reader, database, null, effectiveOptions, cancellationToken);
                }
                else if (reader.Name == "Root")
                {
                    await KdbxXmlTreeCodec.ReadRootAsync(reader, database, null, effectiveOptions, cancellationToken);
                }
                else
                {
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX XML document element.");
                }
            }

            KdbxXmlTreeCodec.ResolveAttachmentReferences(database);
            return database;
        }

        /// <summary>
        /// Validates a document against a KDBX XML schema, refusing the first
        /// violation.
        /// </summary>
        /// <param name="xml">The document to validate.</param>
        /// <param name="schema">The XSD to validate against.</param>
        /// <param name="options">
        /// The limits the document is read under, or <see langword="null"/> for
        /// <see cref="KdbxReadOptions.Default"/>.
        /// </param>
        /// <param name="cancellationToken">Cancels the validation.</param>
        /// <exception cref="KdbxFormatException">
        /// The document violates the schema, or is larger than
        /// <see cref="KdbxReadOptions.MaxXmlBytes"/>.
        /// </exception>
        /// <returns>A task that completes when the document has been validated.</returns>
        public static async ValueTask ValidateAsync(
            Stream xml,
            Stream schema,
            KdbxReadOptions? options = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(xml);
            ArgumentNullException.ThrowIfNull(schema);
            var effectiveOptions = options ?? KdbxReadOptions.Default;
            effectiveOptions.Validate();

            var schemas = new XmlSchemaSet();
            schemas.Add(
                null,
                XmlReader.Create(
                    schema,
                    new XmlReaderSettings
                    {
                        DtdProcessing = DtdProcessing.Prohibit,
                        XmlResolver = null,
                    }));

            var settings = new XmlReaderSettings
            {
                Async = true,
                DtdProcessing = DtdProcessing.Prohibit,
                MaxCharactersInDocument = effectiveOptions.MaxXmlBytes,
                ValidationType = ValidationType.Schema,
                Schemas = schemas,
                XmlResolver = null,
            };
            settings.ValidationEventHandler += (_, eventArgs) =>
                throw new KdbxFormatException(KdbxFailureKind.Malformed, eventArgs.Message);

            using var reader = XmlReader.Create(xml, settings);
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        /// <summary>
        /// Creates the reader every KDBX XML read in this library uses.
        /// </summary>
        /// <param name="source">The document.</param>
        /// <param name="options">
        /// The limits the document is read under, or <see langword="null"/> for
        /// <see cref="KdbxReadOptions.Default"/>.
        /// </param>
        /// <returns>
        /// A reader configured to refuse a DTD, resolve no external entity, and stop
        /// at <see cref="KdbxReadOptions.MaxXmlBytes"/>. Disposing it does not
        /// dispose <paramref name="source"/>.
        /// </returns>
        public static XmlReader CreateReader(Stream source, KdbxReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(source);
            var effectiveOptions = options ?? KdbxReadOptions.Default;
            effectiveOptions.Validate();

            return XmlReader.Create(
                source,
                new XmlReaderSettings
                {
                    Async = true,
                    CloseInput = false,
                    DtdProcessing = DtdProcessing.Prohibit,
                    IgnoreComments = false,
                    IgnoreProcessingInstructions = false,
                    IgnoreWhitespace = false,
                    MaxCharactersFromEntities = 0,
                    MaxCharactersInDocument = effectiveOptions.MaxXmlBytes,
                    XmlResolver = null,
                });
        }

        /// <summary>
        /// Creates the writer every KDBX XML write in this library uses.
        /// </summary>
        /// <param name="destination">Where the document is written.</param>
        /// <returns>
        /// A writer that produces a UTF-8 document with no byte order mark and no
        /// indentation. Disposing it does not dispose <paramref name="destination"/>.
        /// </returns>
        public static XmlWriter CreateWriter(Stream destination)
        {
            ArgumentNullException.ThrowIfNull(destination);
            return XmlWriter.Create(
                destination,
                new XmlWriterSettings
                {
                    Async = true,
                    CloseOutput = false,
                    ConformanceLevel = ConformanceLevel.Document,
                    Encoding = new UTF8Encoding(false),
                    Indent = false,
                    OmitXmlDeclaration = false,
                });
        }

        /// <summary>
        /// Advances a reader to the document's root element and checks its name.
        /// </summary>
        /// <param name="reader">The reader to advance.</param>
        /// <param name="expectedRoot">The root element name the document must carry.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <exception cref="KdbxFormatException">
        /// The document's first element is not <paramref name="expectedRoot"/>, or the
        /// document ends before a root element.
        /// </exception>
        /// <returns>A task that completes when the reader is on the root element.</returns>
        public static async ValueTask MoveToRootAsync(XmlReader reader, string expectedRoot, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(reader);
            ArgumentException.ThrowIfNullOrWhiteSpace(expectedRoot);

            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType is XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace or
                    XmlNodeType.XmlDeclaration or XmlNodeType.ProcessingInstruction or XmlNodeType.Comment)
                {
                    continue;
                }

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != 0 ||
                    !string.Equals(reader.Name, expectedRoot, StringComparison.Ordinal))
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, $"Expected the {expectedRoot} document root.");
                }

                return;
            }

            throw new KdbxFormatException(
                KdbxFailureKind.Malformed,
                $"The XML document does not contain a {expectedRoot} document root.");
        }

        /// <summary>
        /// Reads the text of an element the reader is already positioned on.
        /// </summary>
        /// <param name="reader">The reader, positioned on the element to read.</param>
        /// <param name="elementName">The element name the reader must be on.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The element's text content.</returns>
        /// <exception cref="KdbxFormatException">
        /// The reader is not on an element named <paramref name="elementName"/>.
        /// </exception>
        public static async ValueTask<string> ReadRequiredElementTextAsync(XmlReader reader, string elementName, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(reader);
            ArgumentException.ThrowIfNullOrWhiteSpace(elementName);
            cancellationToken.ThrowIfCancellationRequested();

            if (reader.NodeType != XmlNodeType.Element ||
                !string.Equals(reader.Name, elementName, StringComparison.Ordinal))
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, $"Expected the {elementName} element.");
            }

            return await reader.ReadElementContentAsStringAsync();
        }
    }

    /// <summary>
    /// The state one XML read carries: the limits, the binary pool the document
    /// refers to, and what to do about an extension.
    /// </summary>
    public sealed class KdbxXmlContext
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxXmlContext"/> class.
        /// </summary>
        /// <param name="readOptions">The limits the document is read under.</param>
        /// <param name="binaryRecords">
        /// The binary pool a document's attachments refer to, or
        /// <see langword="null"/> for an empty one. A KeePass XML document has no
        /// pool, so this is normally empty.
        /// </param>
        /// <param name="xmlOptions">
        /// The extension policy, or <see langword="null"/> for the default,
        /// <see cref="KdbxXmlExtensionPolicy.Reject"/>.
        /// </param>
        /// <exception cref="ArgumentNullException"><paramref name="readOptions"/> is <see langword="null"/>.</exception>
        public KdbxXmlContext(
            KdbxReadOptions readOptions,
            IReadOnlyList<KeePassBinaryRecord>? binaryRecords = null,
            KdbxXmlReadOptions? xmlOptions = null)
        {
            ArgumentNullException.ThrowIfNull(readOptions);
            readOptions.Validate();
            this.ReadOptions = readOptions;
            this.BinaryRecords = binaryRecords ?? [];
            this.XmlOptions = xmlOptions ?? new KdbxXmlReadOptions();
        }

        /// <summary>
        /// Gets the limits the document is read under.
        /// </summary>
        public KdbxReadOptions ReadOptions
        {
            get;
        }

        /// <summary>
        /// Gets the binary pool a document's attachment references resolve against.
        /// </summary>
        public IReadOnlyList<KeePassBinaryRecord> BinaryRecords
        {
            get;
        }

        /// <summary>
        /// Gets the extension policy in force.
        /// </summary>
        public KdbxXmlReadOptions XmlOptions
        {
            get;
        }

        /// <summary>
        /// Applies the extension policy to an element or attribute this library does
        /// not recognise.
        /// </summary>
        /// <param name="database">The database being read into.</param>
        /// <param name="location">Where the extension was found, for the message.</param>
        /// <exception cref="KdbxFormatException">
        /// The policy is <see cref="KdbxXmlExtensionPolicy.Reject"/>.
        /// </exception>
        public void HandleUnknownExtension(KeePassDatabase database, string location)
        {
            ArgumentNullException.ThrowIfNull(database);
            ArgumentException.ThrowIfNullOrWhiteSpace(location);
            if (this.XmlOptions.ExtensionPolicy == KdbxXmlExtensionPolicy.Reject)
            {
                throw new KdbxFormatException(KdbxFailureKind.Unsupported, $"Unsupported KDBX XML extension at {location}.");
            }

            database.FormatState.RequireLosslessPreservation(
                $"Unsupported KDBX XML extension at {location}.");
        }
    }
}
