namespace Neotales.Age
{

    /// <summary>
    /// Represents one recipient stanza in an age header.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var stanza = new Stanza("test", ["argument"], body);
    /// Console.WriteLine(stanza.Type);
    /// </code>
    /// </example>
    /// </remarks>
    public sealed record Stanza
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="Stanza"/> class.
        /// Initializes a recipient stanza.
        /// </summary>
        /// <param name="type">The stanza type.</param>
        /// <param name="args">The stanza arguments.</param>
        /// <param name="body">The stanza body.</param>
        public Stanza(string type, string[] args, byte[] body)
        {
            this.Type = type;
            this.Args = args;
            this.Body = body;
        }

        /// <summary>
        /// Gets the stanza type.
        /// </summary>
        public string Type
        {
            get;
        }

        /// <summary>
        /// Gets the stanza arguments.
        /// </summary>
        public string[] Args
        {
            get;
        }

        /// <summary>
        /// Gets the stanza body.
        /// </summary>
        public byte[] Body
        {
            get;
        }
    }
}
