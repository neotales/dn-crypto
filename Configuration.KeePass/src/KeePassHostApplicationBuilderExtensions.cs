using Microsoft.Extensions.Hosting;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// Adds a KeePass database to a host's configuration.
    /// </summary>
    public static class KeePassHostApplicationBuilderExtensions
    {

        /// <summary>
        /// Adds a KeePass database to the host application's configuration.
        /// </summary>
        /// <param name="builder">The host application builder to add the source to.</param>
        /// <param name="configure">Fills in the options.</param>
        /// <returns>
        /// The same builder, so calls chain.
        /// </returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="builder"/> or <paramref name="configure"/> is
        /// <see langword="null"/>.
        /// </exception>
        /// <remarks>
        /// This is the same as
        /// <see cref="KeePassConfigurationBuilderExtensions.AddKeePass"/> on the
        /// builder's configuration, and it is a separate method only so that the
        /// <c>Add</c> on a host reads the way a host's other registrations do.
        /// </remarks>
        public static IHostApplicationBuilder AddKeePassConfiguration(this IHostApplicationBuilder builder, Action<KeePassConfigurationOptions> configure)
        {
            ArgumentNullException.ThrowIfNull(builder);
            builder.Configuration.AddKeePass(configure);
            return builder;
        }
    }
}
