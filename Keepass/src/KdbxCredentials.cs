using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass
{

    /// <summary>
    /// A source of one hashed component of a KDBX composite key.
    /// </summary>
    /// <remarks>
    /// A key file is the obvious implementation, but the interface is the shape the
    /// composite key actually needs, and a caller with a secret in a hardware token
    /// or an environment can supply the same shape without this library knowing where
    /// the secret lives.
    /// </remarks>
    public interface IKdbxCredentialProvider
    {
        /// <summary>
        /// Returns this provider's 32-byte hashed key component.
        /// </summary>
        /// <param name="cancellationToken">Cancels the read, for a provider that has to ask something for it.</param>
        /// <returns>
        /// Exactly 32 bytes. The caller clears the array when it is done with it.
        /// </returns>
        ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default);
    }

    /// <summary>
    /// Builds the KDBX composite key: the SHA-256 of the concatenation of every
    /// hashed key component, in the order the format defines.
    /// </summary>
    /// <remarks>
    /// The password is hashed first, then each key file, and the results are
    /// concatenated and hashed again. The order matters: two files that supply the
    /// same components in a different order are different keys, and a KeePass client
    /// that opens one of them will not open the other.
    /// </remarks>
    public static class KdbxCompositeKey
    {
        /// <summary>
        /// Assembles a composite key from a password and any number of providers.
        /// </summary>
        /// <param name="password">
        /// The password component, or <see langword="null"/> for a key-file-only
        /// database.
        /// </param>
        /// <param name="providers">
        /// The key file and any other component sources, in the order the database
        /// expects them.
        /// </param>
        /// <param name="cancellationToken">Cancels the read, including a provider's own read.</param>
        /// <returns>
        /// The 32-byte composite key, which the caller is responsible for clearing.
        /// </returns>
        /// <exception cref="ArgumentException">
        /// Neither a password nor a provider was supplied. A database with no
        /// credential is refused rather than opened.
        /// </exception>
        /// <exception cref="KdbxFormatException">
        /// A provider returned a component that is not 32 bytes.
        /// </exception>
        public static async ValueTask<byte[]> CreateAsync(
            KdbxPasswordCredential? password,
            IEnumerable<IKdbxCredentialProvider>? providers = null,
            CancellationToken cancellationToken = default)
        {
            var components = new List<byte[]>();
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (password is not null)
                {
                    components.Add(password.GetKeyComponent());
                }

                if (providers is not null)
                {
                    foreach (var provider in providers)
                    {
                        ArgumentNullException.ThrowIfNull(provider);
                        var component = await provider.GetKeyComponentAsync(cancellationToken);
                        components.Add(component);
                        if (component.Length != 32)
                        {
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Credential components must contain 32 bytes.");
                        }
                    }
                }

                if (components.Count == 0)
                {
                    throw new ArgumentException("At least one credential component is required.", nameof(password));
                }

                var input = new byte[components.Count * 32];
                try
                {
                    for (var index = 0; index < components.Count; index++)
                    {
                        components[index].CopyTo(input, index * 32);
                    }

                    return SHA256.HashData(input);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(input);
                }
            }
            finally
            {
                foreach (var component in components)
                {
                    CryptographicOperations.ZeroMemory(component);
                }
            }
        }
    }

    /// <summary>
    /// The master password, held as bytes and cleared on disposal.
    /// </summary>
    /// <remarks>
    /// The password is copied out of the caller's <see cref="ReadOnlySpan{T}"/> of
    /// characters and never becomes a <see cref="string"/>, because a string cannot
    /// be cleared. What the caller passed in is still theirs: if the password came
    /// from a configuration value or an environment variable it is a string in this
    /// process and this type cannot help with that.
    /// </remarks>
    public sealed class KdbxPasswordCredential : IDisposable
    {
        private byte[]? password;

        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxPasswordCredential"/> class.
        /// </summary>
        /// <param name="password">
        /// The password. It is encoded as UTF-8, which is what the KDBX format
        /// specifies.
        /// </param>
        /// <exception cref="ArgumentException"><paramref name="password"/> is empty.</exception>
        public KdbxPasswordCredential(ReadOnlySpan<char> password)
        {
            if (password.IsEmpty)
            {
                throw new ArgumentException("A password is required.", nameof(password));
            }

            this.password = new byte[Encoding.UTF8.GetByteCount(password)];
            Encoding.UTF8.GetBytes(password, this.password);
        }

        /// <summary>
        /// Returns this password's hashed key component: the SHA-256 of its UTF-8
        /// bytes.
        /// </summary>
        /// <returns>32 bytes, which the caller is responsible for clearing.</returns>
        /// <exception cref="ObjectDisposedException">This credential has been disposed.</exception>
        public byte[] GetKeyComponent()
        {
            return SHA256.HashData(this.password ?? throw new ObjectDisposedException(nameof(KdbxPasswordCredential)));
        }

        /// <summary>
        /// Clears the password bytes. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.password is null)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(this.password);
            this.password = null;
        }
    }

    /// <summary>
    /// Combines password and key-file components into a KDBX composite key.
    /// </summary>
    /// <remarks>
    /// Each provider must return a hashed component. Empty password-only
    /// credentials are rejected so callers cannot open a database with no secret.
    /// </remarks>
    public sealed class KdbxCredentials : IDisposable
    {
        private readonly KdbxPasswordCredential? password;
        private readonly IKdbxCredentialProvider[] providers;
        private bool disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxCredentials"/> class.
        /// </summary>
        /// <param name="password">
        /// The master password, or <see langword="null"/> for a key-file-only
        /// database.
        /// </param>
        /// <param name="providers">
        /// The key file and any other component sources, in the order the database
        /// expects them.
        /// </param>
        /// <exception cref="ArgumentException">
        /// Neither a password nor a provider was supplied.
        /// </exception>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="providers"/> or one of its entries is <see langword="null"/>.
        /// </exception>
        public KdbxCredentials(KdbxPasswordCredential? password, params IKdbxCredentialProvider[] providers)
        {
            ArgumentNullException.ThrowIfNull(providers);
            if (password is null && providers.Length == 0)
            {
                throw new ArgumentException("At least one credential component is required.", nameof(password));
            }

            foreach (var provider in providers)
            {
                ArgumentNullException.ThrowIfNull(provider);
            }

            this.password = password;
            this.providers = providers;
        }

        /// <summary>
        /// Assembles the composite key from the components this instance holds.
        /// </summary>
        /// <param name="cancellationToken">Cancels the read, including a provider's own read.</param>
        /// <returns>
        /// The 32-byte composite key, which the caller is responsible for clearing.
        /// </returns>
        /// <exception cref="ObjectDisposedException">This instance has been disposed.</exception>
        public ValueTask<byte[]> CreateCompositeKeyAsync(
            CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(this.disposed, this);
            return KdbxCompositeKey.CreateAsync(this.password, this.providers, cancellationToken);
        }

        /// <summary>
        /// Disposes the password credential and any provider that is disposable.
        /// Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            this.password?.Dispose();
            foreach (var provider in this.providers)
            {
                if (provider is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }
        }
    }
}
