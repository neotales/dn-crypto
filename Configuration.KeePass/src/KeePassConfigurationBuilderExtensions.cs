using Microsoft.Extensions.Configuration;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// Adds a KeePass database to an <see cref="IConfigurationBuilder"/>.
    /// </summary>
    public static class KeePassConfigurationBuilderExtensions
    {

        /// <summary>
        /// Adds a KeePass database as a configuration source.
        /// </summary>
        /// <param name="builder">The builder to add the source to.</param>
        /// <param name="configure">
        /// Fills in the options. It runs before the source is validated, so
        /// anything it sets is checked.
        /// </param>
        /// <returns>
        /// The same builder, so calls chain.
        /// </returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="builder"/> or <paramref name="configure"/> is
        /// <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// The options as configured are not usable; see
        /// <see cref="KeePassConfigurationSource"/>.
        /// </exception>
        /// <remarks>
        /// A vault cannot supply the key that unlocks it, so when
        /// <see cref="KeePassConfigurationOptions.PasswordConfigurationKey"/> or
        /// <see cref="KeePassConfigurationOptions.CredentialsFactory"/> is used
        /// the builder is built once here, before this source is added. That
        /// snapshot is what those two read from; a key that only appears in a
        /// source added after this one is not visible to it.
        /// </remarks>
        public static IConfigurationBuilder AddKeePass(this IConfigurationBuilder builder, Action<KeePassConfigurationOptions> configure)
        {
            ArgumentNullException.ThrowIfNull(builder);
            ArgumentNullException.ThrowIfNull(configure);

            var options = new KeePassConfigurationOptions();
            configure(options);
            var bootstrapConfiguration = options.PasswordConfigurationKey is not null ||
                options.CredentialsFactory is not null
                ? builder.Build()
                : null;
            return builder.Add(new KeePassConfigurationSource(options, bootstrapConfiguration));
        }
    }
}
