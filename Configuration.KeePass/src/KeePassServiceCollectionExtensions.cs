using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// Adds a KeePass database to a host's configuration.
    /// </summary>
    public static class KeePassServiceCollectionExtensions
    {

        /// <summary>
        /// Adds a KeePass database to a configuration manager.
        /// </summary>
        /// <param name="services">
        /// The service collection. It is not used to register anything: a
        /// configuration source is configuration, not a service, and this method
        /// takes the collection so that a host's registrations read the same way
        /// as its other ones.
        /// </param>
        /// <param name="configuration">The configuration manager to add the source to.</param>
        /// <param name="configure">Fills in the options.</param>
        /// <returns>
        /// The same service collection, so calls chain.
        /// </returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="services"/>, <paramref name="configuration"/> or
        /// <paramref name="configure"/> is <see langword="null"/>.
        /// </exception>
        /// <remarks>
        /// An <see cref="IConfigurationManager"/> reloads on its own, so this
        /// method does not register anything that reloads: a change to the
        /// database reaches the application's configuration when the source's own
        /// reloading raises its change token, which the manager forwards.
        /// </remarks>
        public static IServiceCollection AddKeePassConfiguration(
            this IServiceCollection services,
            IConfigurationManager configuration,
            Action<KeePassConfigurationOptions> configure)
        {
            ArgumentNullException.ThrowIfNull(services);
            ArgumentNullException.ThrowIfNull(configuration);
            configuration.AddKeePass(configure);
            return services;
        }
    }
}
