namespace Neotales.Age
{

    /// <summary>
    /// An age identity implemented by an external <c>age-plugin-&lt;name&gt;</c>
    /// process.
    /// </summary>
    public sealed class AgePluginIdentity : AgeIdentity
    {
        private readonly AgePluginClientUI ui;
        private readonly AgePluginClientOptions? options;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginIdentity"/> class.
        /// </summary>
        /// <param name="encoding">The <c>AGE-PLUGIN-NAME-1...</c> identity
        /// encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        public AgePluginIdentity(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            AgePluginEncoding.ParseIdentity(encoding, out var name, out _);
            this.Name = name;
            this.Encoding = encoding;
            this.ui = ui ?? new AgePluginClientUI();
            this.options = options;
        }

        /// <summary>
        /// Gets the identity kind.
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
        /// Gets the original identity encoding.
        /// </summary>
        /// <value>The Bech32 identity encoding.</value>
        public string Encoding
        {
            get;
        }

        /// <summary>
        /// Parses a plugin identity encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed identity.</returns>
        public static AgePluginIdentity Parse(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return new AgePluginIdentity(encoding, ui, options);
        }

        /// <summary>
        /// Encodes identity data for a plugin name.
        /// </summary>
        /// <param name="name">The plugin name.</param>
        /// <param name="data">The identity payload.</param>
        /// <returns>The encoded identity, or an empty string for an invalid name.</returns>
        public static string Encode(string name, byte[]? data)
        {
            return AgePluginEncoding.EncodeIdentity(name, data ?? []);
        }

        /// <summary>
        /// Creates a recipient that passes this identity encoding to the plugin
        /// as an identity-based recipient.
        /// </summary>
        /// <returns>The identity-based plugin recipient.</returns>
        public AgePluginRecipient Recipient()
        {
            return new AgePluginRecipient(
                this.Encoding,
                this.ui,
                this.options,
                identity: true);
        }

        /// <inheritdoc />
        public override string ToString()
        {
            return $"plugin {this.Name}";
        }

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            return AgePluginClient.Unwrap(
                this.Name,
                this.Encoding,
                stanzas,
                this.ui,
                this.options);
        }
    }
}
