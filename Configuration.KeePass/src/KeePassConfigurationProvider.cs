using System.Security.Cryptography;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

using Neotales.KeePass;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// The <see cref="IConfigurationProvider"/> that reads a KeePass database
    /// into configuration.
    /// </summary>
    /// <remarks>
    /// What it binds: the fields of every entry in a chosen group, keyed by the
    /// group path, the entry title and the field name, compared
    /// case-insensitively. <c>Title</c> is the entry's own title and is not
    /// emitted as a value, and <c>UserName</c> is only emitted when
    /// <see cref="KeePassConfigurationOptions.IncludeUserName"/> says so.
    /// <para>
    /// What it does not bind: a database field whose value is an OTP enrolment,
    /// an attachment, a group or entry's settings, or the database's own
    /// metadata. An entry is a flat set of fields and nothing else, so a value
    /// this package does not read is a value it would have to guess at.
    /// </para>
    /// <para>
    /// The database is opened and read once per load, and every buffer holding
    /// key material, a secret or a password is cleared before the load returns. The
    /// loaded database is disposed before the load returns, including when selecting
    /// or projecting an entry fails; only the strings published to the
    /// configuration provider outlive it.
    /// The <c>Data</c> dictionary it publishes is a set of strings, so anything bound
    /// from it is a string in the application's heap; that is what
    /// <see cref="IConfiguration"/> is, and it is worth knowing before putting a
    /// database behind it.
    /// </para>
    /// </remarks>
    public sealed class KeePassConfigurationProvider : ConfigurationProvider, IDisposable
    {
        private const int ReloadDebounceMilliseconds = 250;
        private readonly IConfiguration? bootstrapConfiguration;
        private readonly KeePassConfigurationOptions options;
        private readonly KdbxReadOptions readOptions;
        private readonly Action<Exception>? reloadFailureHandler;
        private readonly Lock reloadLock = new();
        private Exception? lastReloadError;
        private IDisposable? reloadRegistration;
        private FileSystemWatcher? reloadWatcher;
        private Timer? reloadTimer;
        private bool reloadInitialized;
        private bool disposed;

        /// <summary>
        /// Initializes a new instance of the
        /// <see cref="KeePassConfigurationProvider"/> class.
        /// </summary>
        /// <param name="options">
        /// What to read and how. The source validates it before the provider is
        /// built, so a provider from <see cref="KeePassConfigurationSource"/> has
        /// already been checked.
        /// </param>
        /// <param name="bootstrapConfiguration">
        /// The configuration built before this source was added, used to resolve
        /// <see cref="KeePassConfigurationOptions.PasswordConfigurationKey"/> and
        /// passed to <see cref="KeePassConfigurationOptions.CredentialsFactory"/>,
        /// or <see langword="null"/> for none.
        /// </param>
        /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
        public KeePassConfigurationProvider(KeePassConfigurationOptions options, IConfiguration? bootstrapConfiguration = null)
        {
            ArgumentNullException.ThrowIfNull(options);
            this.options = options;
            this.readOptions = options.ReadOptions ?? KdbxReadOptions.Default;
            this.readOptions.Validate();
            this.reloadFailureHandler = options.ReloadFailureHandler;
            this.bootstrapConfiguration = bootstrapConfiguration;
        }

        /// <summary>Gets the last change-triggered reload failure, or null after a successful load.</summary>
        public Exception? LastReloadError => Volatile.Read(ref this.lastReloadError);

        /// <summary>
        /// Reads the database and publishes it as configuration.
        /// </summary>
        /// <exception cref="FileNotFoundException">
        /// The file does not exist and <see cref="KeePassConfigurationOptions.Optional"/>
        /// is set. The published configuration is then empty.
        /// </exception>
        /// <exception cref="DirectoryNotFoundException">
        /// The directory does not exist and
        /// <see cref="KeePassConfigurationOptions.Optional"/> is set. The
        /// published configuration is then empty.
        /// </exception>
        /// <exception cref="InvalidOperationException">No credentials were configured.</exception>
        /// <exception cref="CryptographicException">The password is wrong, or the database has been altered.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database is damaged, uses something this package does not
        /// implement, or asks for more than the read limits allow.
        /// </exception>
        public override void Load()
        {
            try
            {
                this.LoadAsync(CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (FileNotFoundException) when (this.options.Optional)
            {
                this.Data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            }
            catch (DirectoryNotFoundException) when (this.options.Optional)
            {
                this.Data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            }

            this.InitializeReloading();
        }

        /// <summary>
        /// Reads the database and publishes it as configuration, asynchronously.
        /// </summary>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>A task that completes when the configuration has been published.</returns>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
        /// <exception cref="InvalidOperationException">
        /// No credentials were configured, or the credentials factory returned
        /// <see langword="null"/>.
        /// </exception>
        /// <exception cref="CryptographicException">The password is wrong, or the database has been altered.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database is damaged, uses something this package does not
        /// implement, or asks for more than the read limits allow.
        /// </exception>
        public async Task LoadAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using var stream = await this.OpenReadAsync(cancellationToken);
            using var credentials = await this.ResolveCredentialsAsync(cancellationToken);
            using var database = await KdbxFile.LoadAsync(stream, credentials, this.readOptions, cancellationToken);
            var selectedGroup = database.FindGroupByPath(this.options.EntryPathPrefix ?? string.Empty, this.options.PathOptions);
            var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

            if (selectedGroup is not null)
            {
                var groupPath = new List<string>();
                FindGroupPath(database.Root, selectedGroup, groupPath);
                AddGroupEntries(selectedGroup, groupPath, data, this.options);
            }

            this.Data = data;
            Volatile.Write(ref this.lastReloadError, null);
        }

        /// <summary>
        /// Stops watching for changes and releases the watcher and the timer.
        /// Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            lock (this.reloadLock)
            {
                if (this.disposed)
                {
                    return;
                }

                this.disposed = true;
                this.reloadRegistration?.Dispose();
                this.reloadWatcher?.Dispose();
                this.reloadTimer?.Dispose();
            }
        }

        private static void AddGroupEntries(
            KeePassGroup group,
            List<string> groupPath,
            Dictionary<string, string?> data,
            KeePassConfigurationOptions options)
        {
            foreach (var entry in group.Entries)
            {
                ValidatePathSegment(entry.Title, options.PathOptions);
                var values = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
                foreach (var field in entry.Fields)
                {
                    if (string.Equals(field.Key, "Title", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (!options.IncludeUserName &&
                        string.Equals(field.Key, "UserName", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    values[field.Key] = field.Value.RevealText();
                }

                options.ConfigureEntryValues?.Invoke(entry, values);
                foreach (var value in values)
                {
                    var key = ConfigurationPath.Combine([.. groupPath, entry.Title, value.Key]);
                    if (!data.TryAdd(key, value.Value) &&
                        options.DuplicateKeyBehavior == KeePassDuplicateKeyBehavior.Throw)
                    {
                        throw new InvalidOperationException("The KeePass database contains duplicate configuration keys.");
                    }

                    if (options.DuplicateKeyBehavior == KeePassDuplicateKeyBehavior.LastWins)
                    {
                        data[key] = value.Value;
                    }
                }
            }

            foreach (var child in group.Groups)
            {
                ValidatePathSegment(child.Name, options.PathOptions);
                groupPath.Add(child.Name);
                AddGroupEntries(child, groupPath, data, options);
                groupPath.RemoveAt(groupPath.Count - 1);
            }
        }

        private static bool FindGroupPath(KeePassGroup current, KeePassGroup selected, List<string> path)
        {
            if (ReferenceEquals(current, selected))
            {
                return true;
            }

            foreach (var child in current.Groups)
            {
                path.Add(child.Name);
                if (FindGroupPath(child, selected, path))
                {
                    return true;
                }

                path.RemoveAt(path.Count - 1);
            }

            return false;
        }

        private static void ValidatePathSegment(string segment, KeePassPathOptions options)
        {
            if (string.IsNullOrEmpty(segment) || segment.Contains(options.Delimiter))
            {
                throw new ArgumentException(
                    "A group or entry name cannot be empty or contain the path delimiter.",
                    nameof(segment));
            }
        }

        private void InitializeReloading()
        {
            lock (this.reloadLock)
            {
                if (this.reloadInitialized || this.disposed)
                {
                    return;
                }

                this.reloadInitialized = true;
                if (this.options.ReloadOnChange)
                {
                    this.InitializeFileWatcher();
                }

                if (this.options.ReloadTokenFactory is not null)
                {
                    this.reloadRegistration = ChangeToken.OnChange(this.options.ReloadTokenFactory, this.ReloadFromChange);
                }
            }
        }

        private void InitializeFileWatcher()
        {
            var fullPath = Path.GetFullPath(this.options.FilePath!);
            var directory = Path.GetDirectoryName(fullPath)!;
            if (!Directory.Exists(directory))
            {
                return;
            }

            var fileName = Path.GetFileName(fullPath);
            this.reloadTimer = new Timer(_ => this.ReloadFromChange(), null, Timeout.Infinite, Timeout.Infinite);
            var watcher = new FileSystemWatcher(directory, fileName)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            watcher.Changed += this.OnFileChanged;
            watcher.Created += this.OnFileChanged;
            watcher.Deleted += this.OnFileChanged;
            watcher.Renamed += this.OnFileRenamed;
            watcher.Error += this.OnFileWatcherError;
            watcher.EnableRaisingEvents = true;
            this.reloadWatcher = watcher;
        }

        private void OnFileChanged(object sender, FileSystemEventArgs eventArgs)
        {
            this.ScheduleReload();
        }

        private void OnFileRenamed(object sender, RenamedEventArgs eventArgs)
        {
            this.ScheduleReload();
        }

        private void OnFileWatcherError(object sender, ErrorEventArgs eventArgs)
        {
            this.ScheduleReload();
        }

        private void ScheduleReload()
        {
            lock (this.reloadLock)
            {
                if (!this.disposed)
                {
                    this.reloadTimer!.Change(ReloadDebounceMilliseconds, Timeout.Infinite);
                }
            }
        }

        private void ReloadFromChange()
        {
            lock (this.reloadLock)
            {
                if (this.disposed)
                {
                    return;
                }

                try
                {
                    this.LoadAsync(CancellationToken.None).GetAwaiter().GetResult();
                    this.OnReload();
                }
                catch (Exception error)
                {
                    // Keep the last successfully loaded data until a later change can load.
                    Volatile.Write(ref this.lastReloadError, error);
                    try
                    {
                        this.reloadFailureHandler?.Invoke(error);
                    }
                    catch (Exception)
                    {
                        // Failure reporting must not interrupt the provider.
                    }
                }
            }
        }

        private async ValueTask<KdbxCredentials> ResolveCredentialsAsync(
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (this.options.CredentialsFactory is not null)
            {
                var credentials = await this.options.CredentialsFactory(this.bootstrapConfiguration ?? new ConfigurationBuilder().Build(), cancellationToken);
                return credentials ?? throw new InvalidOperationException(
                    "The KeePass credentials factory returned null.");
            }

            string? password;
            if (this.options.Password is not null)
            {
                password = this.options.Password;
            }
            else if (this.options.PasswordConfigurationKey is not null)
            {
                password = this.bootstrapConfiguration?[this.options.PasswordConfigurationKey];
            }
            else if (this.options.PasswordEnvironmentVariable is not null)
            {
                password = Environment.GetEnvironmentVariable(this.options.PasswordEnvironmentVariable);
            }
            else
            {
                password = null;
            }

            if (password is null)
            {
                throw new InvalidOperationException("No KeePass credentials were configured.");
            }

            return new KdbxCredentials(new KdbxPasswordCredential(password.AsSpan()));
        }

        private async ValueTask<Stream> OpenReadAsync(CancellationToken cancellationToken)
        {
            if (this.options.OpenReadAsync is not null)
            {
                return await this.options.OpenReadAsync(cancellationToken);
            }

            return File.OpenRead(this.options.FilePath!);
        }
    }
}
