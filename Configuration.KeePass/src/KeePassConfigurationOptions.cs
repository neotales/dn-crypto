using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

using Neotales.KeePass;

namespace Neotales.Extensions.Configuration.KeePass
{

    /// <summary>
    /// How the provider resolves a key that two entries both produce.
    /// </summary>
    public enum KeePassDuplicateKeyBehavior
    {

        /// <summary>
        /// Refuse to load. The default, because a duplicate key means the vault
        /// and the application disagree about which entry a setting is, and
        /// picking one silently is how the wrong password gets deployed.
        /// </summary>
        Throw,

        /// <summary>
        /// Take the last one, in depth-first document order.
        /// </summary>
        LastWins,
    }

    /// <summary>
    /// What a KeePass configuration source reads and how.
    /// </summary>
    /// <remarks>
    /// Exactly one of <see cref="FilePath"/> and <see cref="OpenReadAsync"/> must
    /// be set, and a source that does neither or both is refused when the source
    /// is constructed rather than when it is first read, so a misconfiguration is
    /// a start-up failure and not a lazy one.
    /// <para>
    /// The password may come from three places, tried in this order: the
    /// <see cref="Password"/> property, the bootstrap configuration under
    /// <see cref="PasswordConfigurationKey"/>, and the environment variable named
    /// by <see cref="PasswordEnvironmentVariable"/>. A
    /// <see cref="CredentialsFactory"/> overrides all three and is how a caller
    /// supplies a key file or a hardware token instead of a password.
    /// </para>
    /// </remarks>
    public sealed class KeePassConfigurationOptions
    {
        /// <summary>Gets or sets the read limits captured when the provider is constructed; null uses the defaults.</summary>
        public KdbxReadOptions? ReadOptions
        {
            get; set;
        }

        /// <summary>Gets or sets a callback for failed change-triggered reloads.</summary>
        /// <remarks>The last good data is retained. Callback exceptions are ignored.</remarks>
        public Action<Exception>? ReloadFailureHandler
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the path of the KDBX file to read. Exactly one of this
        /// and <see cref="OpenReadAsync"/> must be set.
        /// </summary>
        /// <remarks>
        /// A relative path is resolved against the process's current directory,
        /// which is not always what a service means; an absolute path is what a
        /// deployed application wants.
        /// </remarks>
        public string? FilePath
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets how the database is opened, for a caller whose database is
        /// not a file: a stream from a vault service, a resource, or a decrypted
        /// buffer. Exactly one of this and <see cref="FilePath"/> must be set.
        /// </summary>
        /// <remarks>
        /// The stream is disposed by the provider, so it must be one the caller
        /// is giving up.
        /// </remarks>
        public Func<CancellationToken, ValueTask<Stream>>? OpenReadAsync
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the master password, as a literal.
        /// </summary>
        /// <remarks>
        /// This is the least good of the three sources: a literal in a source file
        /// is a secret in a source file. Prefer
        /// <see cref="PasswordConfigurationKey"/> or
        /// <see cref="PasswordEnvironmentVariable"/>, or a
        /// <see cref="CredentialsFactory"/>.
        /// </remarks>
        public string? Password
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a key to read the master password from in the
        /// configuration built before this source was added.
        /// </summary>
        /// <remarks>
        /// A vault cannot supply the key that unlocks it, so this reads from the
        /// sources added before it. The builder is built once, at the point the
        /// source is added, so a key that only appears later is not visible.
        /// </remarks>
        public string? PasswordConfigurationKey
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the name of an environment variable holding the master
        /// password.
        /// </summary>
        public string? PasswordEnvironmentVariable
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a factory for the credentials, which overrides all three
        /// password sources.
        /// </summary>
        /// <remarks>
        /// The factory takes the configuration built before this source was added,
        /// or an empty one, and a cancellation token, and returns the
        /// credentials. The provider disposes them, so the factory must not hand
        /// back an instance it keeps using.
        /// </remarks>
        /// <remarks>
        /// This is how a key file, a hardware token or a secret manager is
        /// supplied: the factory can build any
        /// <see cref="KdbxCredentials"/> and the provider does not care where the
        /// components came from.
        /// </remarks>
        public Func<IConfiguration, CancellationToken, ValueTask<KdbxCredentials>>?
            CredentialsFactory
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets the path of the group to read entries from, or
        /// <see langword="null"/> for the whole database.
        /// </summary>
        /// <remarks>
        /// The keys that result are relative to the selected group, not to the
        /// root, so a prefix here does not appear in the configuration keys. An
        /// empty string, which is the default, means the root group, and so every
        /// entry in the database.
        /// </remarks>
        public string? EntryPathPrefix
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether the <c>UserName</c> field is
        /// bound. The default is <see langword="false"/>, because a user name is
        /// an account identifier rather than a secret and a configuration surface
        /// that carries account names is a wider one than a deployment needs.
        /// </summary>
        public bool IncludeUserName
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a callback that may add, remove or rewrite an entry's
        /// values before they become configuration keys.
        /// </summary>
        /// <remarks>
        /// The callback is given the entry being read and the values collected
        /// from it, keyed by field name and case-insensitive, and it owns that
        /// dictionary until it returns. This is where an entry's shape is
        /// adapted: a field called <c>password</c> renamed to <c>Password</c>, a
        /// custom field promoted, or a value left out. It runs per entry, so it
        /// must not depend on what another entry contributed.
        /// </remarks>
        public Action<KeePassEntry, IDictionary<string, string?>>? ConfigureEntryValues
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets how a group or entry name is matched and split into a key
        /// path. The default is <c>/</c> and an ordinal case-insensitive
        /// comparison, which is what a KeePass client does.
        /// </summary>
        public KeePassPathOptions PathOptions { get; set; } = new();

        /// <summary>
        /// Gets or sets what to do when two entries produce the same key. The
        /// default is <see cref="KeePassDuplicateKeyBehavior.Throw"/>.
        /// </summary>
        public KeePassDuplicateKeyBehavior DuplicateKeyBehavior { get; set; } = KeePassDuplicateKeyBehavior.Throw;

        /// <summary>
        /// Gets or sets a value indicating whether a missing file is an empty
        /// configuration rather than a failure. The default is
        /// <see langword="false"/>, so a vault that has not been mounted fails the
        /// application at start-up rather than starting with no secrets.
        /// </summary>
        public bool Optional
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether the provider watches the file
        /// and reloads when it changes. The default is <see langword="false"/>.
        /// </summary>
        /// <remarks>
        /// Only supported with <see cref="FilePath"/>. A reload that cannot read
        /// the file keeps the last data that loaded rather than emptying the
        /// configuration, so a half-written file does not take an application
        /// down. Change events are debounced, because a save that replaces a file
        /// raises several.
        /// </remarks>
        public bool ReloadOnChange
        {
            get; set;
        }

        /// <summary>
        /// Gets or sets a factory for a change token that signals the database
        /// changed, for a database that is not a file on disk.
        /// </summary>
        /// <remarks>
        /// Requires <see cref="OpenReadAsync"/>. The provider subscribes through
        /// <c>ChangeToken.OnChange</c>, so a token that fires more than once
        /// reloads more than once.
        /// </remarks>
        public Func<IChangeToken>? ReloadTokenFactory
        {
            get; set;
        }
    }
}
