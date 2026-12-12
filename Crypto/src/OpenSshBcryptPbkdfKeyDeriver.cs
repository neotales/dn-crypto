using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Derives keys with OpenSSH bcrypt PBKDF.
    /// </summary>
    public sealed class OpenSshBcryptPbkdfKeyDeriver : IKeyDeriver
    {
        private readonly int rounds;

        /// <summary>
        /// Initializes a new instance of the <see cref="OpenSshBcryptPbkdfKeyDeriver"/> class.
        /// </summary>
        /// <param name="rounds">The positive OpenSSH bcrypt PBKDF round count.</param>
        public OpenSshBcryptPbkdfKeyDeriver(int rounds)
        {
            if (rounds is < 1 or > OpenSshBcryptPbkdf.MaximumRounds)
            {
                var message =
                    $"OpenSSH bcrypt KDF rounds must be between 1 and {OpenSshBcryptPbkdf.MaximumRounds}.";
                throw new ArgumentOutOfRangeException(nameof(rounds), message);
            }

            this.rounds = rounds;
        }

        /// <inheritdoc/>
        public KeyDerivationAlgorithm Algorithm
        {
            get
            {
                return KeyDerivationAlgorithm.OpenSshBcryptPbkdf;
            }
        }

        /// <inheritdoc/>
        public void DeriveKey(
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> salt,
            Span<byte> destination,
            CancellationToken cancellationToken = default)
        {
            var key = OpenSshBcryptPbkdf.DeriveKey(secret, salt, this.rounds, destination.Length, cancellationToken);

            try
            {
                key.CopyTo(destination);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }
}
