using System.Globalization;
using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// The age <c>scrypt</c> passphrase stanza: scrypt with a 16-byte random salt, the
    /// label prefixed to that salt, <c>r</c> of 8, <c>p</c> of 1, and a work factor that
    /// is the base two logarithm of the cost.
    /// </summary>
    /// <remarks>
    /// The work factor lives in the header, which means it is attacker controlled on a
    /// file a caller did not create. Every path that reaches the derivation goes
    /// through <see cref="TryParseWorkFactor(string?, int, out int)"/>, which refuses a
    /// factor above the caller's ceiling before any work is done.
    /// </remarks>
    internal static class ScryptAge
    {
        /// <summary>The stanza type the age specification gives a passphrase recipient.</summary>
        internal const string Type = "scrypt";

        /// <summary>The work factor used when an encrypting caller does not choose one.</summary>
        internal const int DefaultWorkFactor = 18;

        /// <summary>The work factor ceiling used when a decrypting caller does not choose one.</summary>
        internal const int DefaultMaxWorkFactor = 22;

        /// <summary>The smallest work factor the age specification permits.</summary>
        internal const int MinimumWorkFactor = 1;

        /// <summary>The largest work factor the age specification permits.</summary>
        internal const int MaximumWorkFactor = 30;

        /// <summary>The salt length the age specification fixes.</summary>
        internal const int SaltLength = 16;

        /// <summary>The file key length the age specification fixes.</summary>
        internal const int FileKeyLength = 16;

        /// <summary>The length of a wrapped file key: the 16-byte key and its 16-byte tag.</summary>
        internal const int WrappedKeyLength = 32;

        private static readonly byte[] label =
            "age-encryption.org/v1/scrypt"u8.ToArray();

        /// <summary>
        /// Refuses a work factor the age specification does not permit.
        /// </summary>
        /// <param name="workFactor">The log2 scrypt cost to use for encryption.</param>
        /// <exception cref="ArgumentOutOfRangeException">The factor is outside 1 through 30.</exception>
        internal static void ValidateWorkFactor(int workFactor)
        {
            if (workFactor < MinimumWorkFactor ||
                workFactor > MaximumWorkFactor)
            {
                var message = $"The scrypt work factor must be between {MinimumWorkFactor} " +
                    $"and {MaximumWorkFactor}.";
                throw new ArgumentOutOfRangeException(nameof(workFactor), message);
            }
        }

        /// <summary>
        /// Refuses a work factor ceiling the age specification does not permit.
        /// </summary>
        /// <param name="maxWorkFactor">The largest log2 scrypt cost to accept.</param>
        /// <exception cref="ArgumentOutOfRangeException">The factor is outside 1 through 30.</exception>
        internal static void ValidateMaxWorkFactor(int maxWorkFactor)
        {
            if (maxWorkFactor < MinimumWorkFactor ||
                maxWorkFactor > MaximumWorkFactor)
            {
                var message = $"The maximum scrypt work factor must be between {MinimumWorkFactor} " +
                    $"and {MaximumWorkFactor}.";
                throw new ArgumentOutOfRangeException(nameof(maxWorkFactor), message);
            }
        }

        /// <summary>
        /// Parses a work factor against the default ceiling.
        /// </summary>
        /// <param name="value">The stanza argument, which must be decimal digits.</param>
        /// <param name="workFactor">The parsed work factor, or zero when the value is refused.</param>
        /// <returns><see langword="true"/> when the value is a work factor within the ceiling.</returns>
        internal static bool TryParseWorkFactor(string? value, out int workFactor)
        {
            return TryParseWorkFactor(value, DefaultMaxWorkFactor, out workFactor);
        }

        /// <summary>
        /// Parses a work factor against an explicit ceiling, refusing anything above it
        /// before the derivation is reached.
        /// </summary>
        /// <param name="value">The stanza argument, which must be decimal digits.</param>
        /// <param name="maxWorkFactor">The largest work factor to accept.</param>
        /// <param name="workFactor">The parsed work factor, or zero when the value is refused.</param>
        /// <returns><see langword="true"/> when the value is a work factor within the ceiling.</returns>
        internal static bool TryParseWorkFactor(
            string? value,
            int maxWorkFactor,
            out int workFactor)
        {
            workFactor = 0;
            if (maxWorkFactor < MinimumWorkFactor ||
                maxWorkFactor > MaximumWorkFactor ||
                string.IsNullOrEmpty(value) ||
                value[0] < '1' ||
                value[0] > '9')
            {
                return false;
            }

            for (var index = 1; index < value.Length; index++)
            {
                if (value[index] < '0' || value[index] > '9')
                {
                    return false;
                }
            }

            if (!int.TryParse(
                value,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out workFactor))
            {
                return false;
            }

            if (workFactor > maxWorkFactor)
            {
                workFactor = 0;
                return false;
            }

            return true;
        }

        /// <summary>
        /// Derives the scrypt wrap key for a passphrase and salt.
        /// </summary>
        /// <param name="password">The UTF-8 passphrase bytes.</param>
        /// <param name="salt">The 16-byte stanza salt.</param>
        /// <param name="workFactor">The log2 scrypt cost.</param>
        /// <returns>The 32-byte wrap key.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The work factor is outside 1 through 30.</exception>
        /// <exception cref="ArgumentException">The salt is not 16 bytes.</exception>
        internal static byte[] DeriveWrapKey(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            int workFactor)
        {
            ValidateWorkFactor(workFactor);
            if (salt.Length != SaltLength)
            {
                throw new ArgumentException("The scrypt salt must be 16 bytes.", nameof(salt));
            }

            var scryptSalt = new byte[label.Length + SaltLength];
            var wrapKey = new byte[32];
            try
            {
                label.CopyTo(scryptSalt);
                salt.CopyTo(scryptSalt.AsSpan(label.Length));
                var cost = 1 << workFactor;
                Scrypt.DeriveKey(
                    password,
                    scryptSalt,
                    wrapKey,
                    new ScryptParameters
                    {
                        Cost = cost,
                        BlockSize = 8,
                        Parallelization = 1,
                        MaximumMemoryBytes = EstimateWorkBytes(cost),
                    });
                return wrapKey;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(wrapKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(scryptSalt);
            }
        }

        private static long EstimateWorkBytes(int cost)
        {
            const int blockLength = 2 * 64 * 8;
            var memoryBytes = (long)blockLength * cost;
            return memoryBytes + (blockLength * 3L) + 4096L;
        }
    }

    /// <summary>
    /// An age recipient that wraps the file key to a passphrase with scrypt.
    /// </summary>
    internal sealed class ScryptAgeRecipient : AgeRecipient
    {
        private readonly byte[] password;
        private readonly int workFactor;

        /// <summary>
        /// Initializes a new instance of the <see cref="ScryptAgeRecipient"/> class.
        /// </summary>
        /// <param name="password">The UTF-8 passphrase bytes.</param>
        /// <param name="workFactor">The log2 scrypt cost to write into the stanza.</param>
        internal ScryptAgeRecipient(byte[] password, int workFactor)
        {
            this.password = password;
            this.workFactor = workFactor;
        }

        /// <inheritdoc/>
        public override string Kind => ScryptAge.Type;

        /// <inheritdoc/>
        public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
        {
            var salt = RandomNumberGenerator.GetBytes(ScryptAge.SaltLength);
            byte[]? wrapKey = null;
            try
            {
                wrapKey = ScryptAge.DeriveWrapKey(this.password, salt, this.workFactor);
                return
                [
                    new Stanza(
                        ScryptAge.Type,
                        [
                            AgeBase64.Encode(salt),
                            this.workFactor.ToString(CultureInfo.InvariantCulture),
                        ],
                        CryptoPrimitives.AeadEncrypt(wrapKey, fileKey)),
                ];
            }
            finally
            {
                if (wrapKey is not null)
                {
                    CryptographicOperations.ZeroMemory(wrapKey);
                }
            }
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            CryptographicOperations.ZeroMemory(this.password);
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// An age identity that unwraps a scrypt stanza with a passphrase.
    /// </summary>
    internal sealed class ScryptAgeIdentity : AgeIdentity
    {
        private readonly byte[] password;
        private readonly int maxWorkFactor;

        /// <summary>
        /// Initializes a new instance of the <see cref="ScryptAgeIdentity"/> class with
        /// the default work factor ceiling.
        /// </summary>
        /// <param name="password">The UTF-8 passphrase bytes.</param>
        internal ScryptAgeIdentity(byte[] password)
            : this(password, ScryptAge.DefaultMaxWorkFactor)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="ScryptAgeIdentity"/> class with
        /// an explicit work factor ceiling.
        /// </summary>
        /// <param name="password">The UTF-8 passphrase bytes.</param>
        /// <param name="maxWorkFactor">
        /// The largest log2 scrypt cost accepted in a stanza.
        /// </param>
        internal ScryptAgeIdentity(byte[] password, int maxWorkFactor)
        {
            this.password = password;
            this.maxWorkFactor = maxWorkFactor;
        }

        /// <inheritdoc/>
        public override string Kind => ScryptAge.Type;

        /// <inheritdoc/>
        public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
        {
            foreach (var stanza in stanzas)
            {
                if (string.Equals(stanza.Type, ScryptAge.Type, StringComparison.Ordinal) &&
                    stanzas.Count != 1)
                {
                    throw new AgeException(
                        "A passphrase-encrypted file must have a single scrypt recipient.");
                }
            }

            foreach (var stanza in stanzas)
            {
                if (!string.Equals(stanza.Type, ScryptAge.Type, StringComparison.Ordinal))
                {
                    continue;
                }

                if (stanza.Args.Length != 2 ||
                    stanza.Body.Length != ScryptAge.WrappedKeyLength)
                {
                    throw new AgeException("The scrypt recipient stanza is malformed.");
                }

                if (!ScryptAge.TryParseWorkFactor(
                    stanza.Args[1],
                    this.maxWorkFactor,
                    out var workFactor))
                {
                    throw new AgeException("The scrypt recipient work factor is invalid.");
                }

                byte[]? salt = null;
                byte[]? wrapKey = null;
                byte[]? fileKey = null;
                try
                {
                    try
                    {
                        salt = AgeBase64.Decode(stanza.Args[0]);
                    }
                    catch (FormatException exception)
                    {
                        throw new AgeException(
                            "The scrypt recipient salt is invalid.",
                            exception);
                    }

                    if (salt.Length != ScryptAge.SaltLength)
                    {
                        throw new AgeException("The scrypt recipient stanza is malformed.");
                    }

                    wrapKey = ScryptAge.DeriveWrapKey(
                        this.password,
                        salt,
                        workFactor);
                    fileKey = CryptoPrimitives.AeadDecrypt(wrapKey, stanza.Body);
                    if (fileKey is { Length: ScryptAge.FileKeyLength })
                    {
                        var result = fileKey;
                        fileKey = null;
                        return result;
                    }
                }
                finally
                {
                    if (salt is not null)
                    {
                        CryptographicOperations.ZeroMemory(salt);
                    }

                    if (wrapKey is not null)
                    {
                        CryptographicOperations.ZeroMemory(wrapKey);
                    }

                    if (fileKey is not null)
                    {
                        CryptographicOperations.ZeroMemory(fileKey);
                    }
                }
            }

            throw new AgeIdentityMismatchException(this.Kind);
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            CryptographicOperations.ZeroMemory(this.password);
            base.Dispose(disposing);
        }
    }
}
