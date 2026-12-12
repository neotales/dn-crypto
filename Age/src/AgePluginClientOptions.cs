namespace Neotales.Age
{

    /// <summary>
    /// Configures how an age plugin client process is located and run.
    /// </summary>
    public sealed class AgePluginClientOptions
    {
        /// <summary>
        /// Gets the directory containing the <c>age-plugin-&lt;name&gt;</c>
        /// executable.
        /// </summary>
        /// <value>The plugin directory, or <see langword="null"/> to use
        /// <c>PATH</c>.</value>
        public string? PluginDirectory
        {
            get; init;
        }

        /// <summary>
        /// Gets the working directory used for the plugin process.
        /// </summary>
        /// <value>The working directory, or <see langword="null"/> to use a
        /// private directory below the system temporary directory.</value>
        public string? WorkingDirectory
        {
            get; init;
        }
    }
}
