namespace Neotales.Age
{

    /// <summary>
    /// An age recipient implemented by an external <c>age-plugin-&lt;name&gt;</c>
    /// process.
    /// </summary>
    public sealed class AgePluginRecipient : AgeRecipient, IAgeRecipientWithLabels
    {
        private readonly AgePluginClientUI ui;
        private readonly AgePluginClientOptions? options;
        private readonly bool identity;
        private IReadOnlyList<string> labels = [];
        private IReadOnlyList<Stanza> lastStanzas = [];

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginRecipient"/> class.
        /// </summary>
        /// <param name="encoding">The <c>age1name1...</c> recipient encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        public AgePluginRecipient(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
            : this(encoding, ui, options, identity: false)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginRecipient"/> class for
        /// an identity encoding, which is the shape the server uses when it registers
        /// the plugin as an identity rather than as a recipient.
        /// </summary>
        /// <param name="encoding">The plugin encoding.</param>
        /// <param name="ui">The client the plugin talks to, or null for a process server.</param>
        /// <param name="options">The interaction options.</param>
        /// <param name="identity">Whether the encoding is an identity encoding.</param>
        /// <exception cref="FormatException">The encoding is invalid.</exception>
        internal AgePluginRecipient(
            string encoding,
            AgePluginClientUI? ui,
            AgePluginClientOptions? options,
            bool identity)
        {
            if (identity)
            {
                AgePluginEncoding.ParseIdentity(encoding, out var identityName, out _);
                this.Name = identityName;
            }
            else
            {
                AgePluginEncoding.ParseRecipient(encoding, out var recipientName, out _);
                this.Name = recipientName;
            }

            this.Encoding = encoding;
            this.ui = ui ?? new AgePluginClientUI();
            this.options = options;
            this.identity = identity;
        }

        /// <summary>
        /// Gets the recipient kind.
        /// </summary>
        /// <value>The value <c>plugin</c>.</value>
        public override string Kind => "plugin";

        /// <summary>
        /// Gets the lower-case plugin name.
        /// </summary>
        /// <value>The plugin name.</value>
        public string Name
        {
            get;
        }

        /// <summary>
        /// Gets the original recipient encoding.
        /// </summary>
        /// <value>The Bech32 recipient encoding.</value>
        public string Encoding
        {
            get;
        }

        /// <summary>
        /// Gets the labels returned by the most recent wrap operation.
        /// </summary>
        /// <value>The labels, or an empty list when the plugin returned none.</value>
        public override IReadOnlyList<string> Labels => this.labels;

        /// <inheritdoc />
        public override string ToString()
        {
            return this.identity ? "<identity-based recipient>" : this.Encoding;
        }

        /// <summary>
        /// Gets the stanzas returned by the most recent wrap operation.
        /// </summary>
        /// <value>The internal age stanzas.</value>
        /// <summary>
        /// Gets the stanzas the plugin returned for the most recent wrap, which a
        /// server writes to the wire.
        /// </summary>
        internal IReadOnlyList<Stanza> Stanzas => this.lastStanzas;

        /// <summary>
        /// Parses a plugin recipient encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed recipient.</returns>
        public static AgePluginRecipient Parse(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return new AgePluginRecipient(encoding, ui, options);
        }

        /// <summary>
        /// Encodes recipient data for a plugin name.
        /// </summary>
        /// <param name="name">The plugin name.</param>
        /// <param name="data">The recipient payload.</param>
        /// <returns>The encoded recipient, or an empty string for an invalid name.</returns>
        public static string Encode(string name, byte[]? data)
        {
            return AgePluginEncoding.EncodeRecipient(name, data ?? []);
        }

        /// <summary>
        /// Wraps a file key and returns the labels supplied by the plugin.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <param name="labels">The labels returned by the plugin.</param>
        /// <returns>The recipient stanzas returned by the plugin.</returns>
        public IReadOnlyList<Stanza> WrapWithLabels(
            byte[] fileKey,
            out IReadOnlyList<string> labels)
        {
            var result = this.WrapWithLabels(fileKey);
            labels = result.Labels;
            return result.Stanzas;
        }

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            return this.WrapWithLabels(fileKey, out _);
        }

        /// <summary>
        /// Wraps the file key by running the plugin, recording the stanzas it returned
        /// and the labels it declared.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <returns>The stanzas and labels the plugin returned.</returns>
        /// <exception cref="AgePluginNoMatchException">The plugin declined the recipient.</exception>
        /// <exception cref="AgePluginProtocolException">The plugin did not follow the protocol.</exception>
        internal AgePluginWrapResult WrapWithLabels(byte[] fileKey)
        {
            this.labels = [];
            this.lastStanzas = [];
            var result = AgePluginClient.Wrap(
                this.Name,
                this.Encoding,
                fileKey,
                this.identity,
                this.ui,
                this.options);
            this.labels = [.. result.Labels];
            this.lastStanzas = [.. result.Stanzas];
            return result;
        }
    }
}
