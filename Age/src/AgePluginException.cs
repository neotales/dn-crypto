namespace Neotales.Age
{

    /// <summary>
    /// Represents an error reported while running an age plugin client.
    /// </summary>
    public class AgePluginException : AgeException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        public AgePluginException(string? message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        /// <param name="innerException">The underlying exception.</param>
        public AgePluginException(string? message, Exception? innerException)
            : base(message, innerException)
        {
        }

        /// <summary>
        /// Gets the plugin name associated with the error, if available.
        /// </summary>
        /// <value>The plugin name, or an empty string when it is unavailable.</value>
        public string PluginName { get; internal set; } = string.Empty;
    }

    /// <summary>
    /// Represents a malformed response from an age plugin process.
    /// </summary>
    public sealed class AgePluginProtocolException : AgePluginException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginProtocolException"/>
        /// class.
        /// </summary>
        /// <param name="pluginName">The plugin name.</param>
        /// <param name="message">The exception message.</param>
        /// <param name="innerException">The underlying exception, if any.</param>
        public AgePluginProtocolException(
            string pluginName,
            string message,
            Exception? innerException = null)
            : base(FormatMessage(pluginName, message), innerException)
        {
            this.PluginName = pluginName;
        }

        private static string FormatMessage(string pluginName, string message)
        {
            return $"{pluginName} plugin: {message}";
        }
    }

    /// <summary>
    /// Represents a failure to start or run an age plugin process.
    /// </summary>
    public class AgePluginProcessException : AgePluginException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginProcessException"/>
        /// class.
        /// </summary>
        /// <param name="pluginName">The plugin name.</param>
        /// <param name="message">The exception message.</param>
        /// <param name="innerException">The underlying exception, if any.</param>
        public AgePluginProcessException(
            string pluginName,
            string message,
            Exception? innerException = null)
            : base($"{pluginName} plugin: {message}", innerException)
        {
            this.PluginName = pluginName;
        }
    }

    /// <summary>
    /// Represents an age plugin executable that could not be found.
    /// </summary>
    public sealed class AgePluginNotFoundException : AgePluginProcessException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginNotFoundException"/>
        /// class.
        /// </summary>
        /// <param name="pluginName">The plugin name.</param>
        /// <param name="innerException">The underlying process error.</param>
        public AgePluginNotFoundException(
            string pluginName,
            Exception? innerException = null)
            : base(pluginName, "plugin executable was not found", innerException)
        {
        }
    }

    /// <summary>
    /// Represents a plugin identity that did not match the supplied stanzas.
    /// </summary>
    public sealed class AgePluginNoMatchException : AgePluginException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginNoMatchException"/>
        /// class.
        /// </summary>
        /// <param name="pluginName">The plugin name.</param>
        /// <param name="stanzaTypes">The stanza types supplied to the plugin.</param>
        public AgePluginNoMatchException(
            string pluginName,
            IReadOnlyList<string>? stanzaTypes = null)
            : base($"{pluginName} plugin: no matching identity")
        {
            this.PluginName = pluginName;
            this.StanzaTypes = stanzaTypes is null
                ? []
                : stanzaTypes.ToArray();
        }

        /// <summary>
        /// Gets the stanza types supplied to the plugin.
        /// </summary>
        /// <value>An immutable snapshot of the stanza types.</value>
        public IReadOnlyList<string> StanzaTypes
        {
            get;
        }
    }
}
