namespace Neotales.Age
{

    /// <summary>
    /// Provides optional user-interaction callbacks to an age plugin client.
    /// </summary>
    public sealed class AgePluginClientUI
    {
        /// <summary>
        /// Gets the callback used to display a plugin message.
        /// </summary>
        /// <value>The message callback, or <see langword="null"/> when messages
        /// cannot be displayed.</value>
        public Action<string, string>? DisplayMessage
        {
            get; init;
        }

        /// <summary>
        /// Gets the callback used to request a value from the user.
        /// </summary>
        /// <value>The value callback, or <see langword="null"/> when values
        /// cannot be requested.</value>
        public Func<string, string, bool, string>? RequestValue
        {
            get; init;
        }

        /// <summary>
        /// Gets the callback used to request a confirmation.
        /// </summary>
        /// <value>The confirmation callback, or <see langword="null"/> when
        /// confirmations cannot be requested.</value>
        public Func<string, string, string, string, bool>? Confirm
        {
            get; init;
        }

        /// <summary>
        /// Gets the callback invoked after the plugin has waited for five
        /// seconds.
        /// </summary>
        /// <value>The wait callback, or <see langword="null"/> when no callback is
        /// needed.</value>
        public Action<string>? WaitTimer
        {
            get; init;
        }
    }
}
