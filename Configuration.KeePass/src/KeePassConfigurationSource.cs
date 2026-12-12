using Microsoft.Extensions.Configuration;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// The <see cref="IConfigurationSource"/> that adds a KeePass database to a
    /// configuration.
    /// </summary>
    /// <remarks>
    /// The options are validated here rather than in the provider, so a
    /// misconfiguration is a failure when the source is added rather than when
    /// the configuration is first built. That matters because
    /// <see cref="IConfigurationBuilder.Build"/> is often the first thing a
    /// process does, and a database that fails to open there takes the
    /// application down with a message about the wrong thing.
    /// </remarks>
    public sealed class KeePassConfigurationSource : IConfigurationSource
    {

        /// <summary>
        /// Initializes a new instance of the
        /// <see cref="KeePassConfigurationSource"/> class.
        /// </summary>
        /// <param name="options">What to read and how.</param>
        /// <param name="bootstrapConfiguration">
        /// The configuration built before this source was added, used to resolve
        /// <see cref="KeePassConfigurationOptions.PasswordConfigurationKey"/> and
        /// passed to <see cref="KeePassConfigurationOptions.CredentialsFactory"/>,
        /// or <see langword="null"/> for none.
        /// </param>
        /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">
        /// Neither or both of <see cref="KeePassConfigurationOptions.FilePath"/>
        /// and <see cref="KeePassConfigurationOptions.OpenReadAsync"/> are set,
        /// <see cref="KeePassConfigurationOptions.ReloadOnChange"/> is set
        /// without a file path, or a reload token factory is set without
        /// <see cref="KeePassConfigurationOptions.OpenReadAsync"/>.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <see cref="KeePassConfigurationOptions.PathOptions"/> is
        /// <see langword="null"/>, or
        /// <see cref="KeePassConfigurationOptions.DuplicateKeyBehavior"/> is not
        /// a defined value.
        /// </exception>
        public KeePassConfigurationSource(KeePassConfigurationOptions options, IConfiguration? bootstrapConfiguration = null)
        {
            ArgumentNullException.ThrowIfNull(options);
            Validate(options);
            this.Options = options;
            this.BootstrapConfiguration = bootstrapConfiguration;
        }

        /// <summary>
        /// Gets what to read and how.
        /// </summary>
        public KeePassConfigurationOptions Options
        {
            get;
        }

        /// <summary>
        /// Gets the configuration built before this source was added, or
        /// <see langword="null"/> for none.
        /// </summary>
        public IConfiguration? BootstrapConfiguration
        {
            get;
        }

        /// <summary>
        /// Creates the provider that does the reading.
        /// </summary>
        /// <param name="builder">The builder this source was added to.</param>
        /// <returns>A provider over <see cref="Options"/>.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="builder"/> is <see langword="null"/>.</exception>
        public IConfigurationProvider Build(IConfigurationBuilder builder)
        {
            ArgumentNullException.ThrowIfNull(builder);
            return new KeePassConfigurationProvider(this.Options, this.BootstrapConfiguration);
        }

        private static void Validate(KeePassConfigurationOptions options)
        {
            if ((options.FilePath is null) == (options.OpenReadAsync is null))
            {
                throw new ArgumentException("Exactly one of FilePath or OpenReadAsync must be configured.", nameof(options));
            }

            ArgumentNullException.ThrowIfNull(options.PathOptions);
            if (!Enum.IsDefined(options.DuplicateKeyBehavior))
            {
                throw new ArgumentOutOfRangeException(nameof(options));
            }

            if (options.ReloadOnChange && options.FilePath is null)
            {
                throw new ArgumentException("ReloadOnChange is only supported when FilePath is configured.", nameof(options));
            }

            if (options.ReloadTokenFactory is not null && options.OpenReadAsync is null)
            {
                throw new ArgumentException("ReloadTokenFactory requires OpenReadAsync.", nameof(options));
            }
        }
    }
}
