using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// Provides Argon2 hashing configured for password hashing.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var hash = Argon2Id.DeriveKey("password"u8, "salt"u8, "iv"u8);
    /// Assert.Equal(32, hash.Length);
    /// </code>
    /// </example>
    /// </remarks>
    public static class Argon2Id
    {
        /// <summary>
        /// Derives a fixed-length hash using Argon2id.
        /// </summary>
        /// <param name="password">The user supplied secret.</param>
        /// <param name="salt">The public per-hash salt.</param>
        /// <param name="iv">
        /// A per-hash initialization vector to include as extra keyed context.
        /// </param>
        /// <param name="parameters">Optional derivation parameters.</param>
        /// <returns>A derived hash byte array.</returns>
        /// <remarks>
        /// The known secret followed by the IV is passed as Argon2's secret input.
        /// Older implementations used zero bytes of the same total length instead,
        /// so correcting the input changes derived keys from those implementations.
        /// </remarks>
        /// <example>
        /// <code lang="csharp">
        /// var parameters = new Argon2Parameters
        /// {
        ///     Iterations = 3,
        ///     MemorySizeKiB = 64,
        ///     DegreeOfParallelism = 1,
        ///     TagLength = 32
        /// };
        /// var hash = Argon2Id.DeriveKey("password"u8, "salt"u8, "iv"u8, parameters);
        /// </code>
        /// </example>
        public static byte[] DeriveKey(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> iv,
            Argon2Parameters? parameters = null)
            => DeriveKeyCore(password, salt, iv, parameters, false, false);

        /// <summary>Derives a compatibility hash for verifying older records only.</summary>
        /// <param name="password">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="iv">The stored IV.</param>
        /// <param name="parameters">The parameters.</param>
        /// <param name="legacyAddressRefresh">Uses the pre-fix address schedule.</param>
        /// <param name="legacyWrapper">Reproduces the formerly ignored secret and IV contents.</param>
        /// <returns>The compatibility hash.</returns>
        internal static byte[] DeriveLegacyKey(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> iv,
            Argon2Parameters parameters,
            bool legacyAddressRefresh,
            bool legacyWrapper)
            => DeriveKeyCore(password, salt, iv, parameters, legacyAddressRefresh, legacyWrapper);

        private static byte[] DeriveKeyCore(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> iv,
            Argon2Parameters? parameters,
            bool legacyAddressRefresh,
            bool legacyWrapper)
        {
            var source = parameters ?? Argon2Parameters.SecondRecommended;

            if (source.MaximumInputBytes < 1 ||
                iv.Length > source.MaximumInputBytes ||
                source.KnownSecretLength > source.MaximumInputBytes - iv.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(parameters), "The IV and known secret exceed the configured input limit.");
            }

            byte[]? knownSecret = null;
            byte[]? associatedData = null;
            byte[]? withIv = null;
            Argon2Parameters? argonParameters = null;
            try
            {
                knownSecret = source.KnownSecret;
                associatedData = source.AssociatedData;
                withIv = new byte[knownSecret.Length + iv.Length];
                if (!legacyWrapper)
                {
                    knownSecret.CopyTo(withIv);
                    iv.CopyTo(withIv.AsSpan(knownSecret.Length));
                }

                argonParameters = new Argon2Parameters();
                argonParameters.Variant = Argon2Variant.Argon2id;
                argonParameters.Iterations = source.Iterations;
                argonParameters.MemorySizeKiB = source.MemorySizeKiB;
                argonParameters.DegreeOfParallelism = source.DegreeOfParallelism;
                argonParameters.TagLength = source.TagLength;
                argonParameters.MaximumIterations = source.MaximumIterations;
                argonParameters.MaximumMemorySizeKiB = source.MaximumMemorySizeKiB;
                argonParameters.MaximumTagLength = source.MaximumTagLength;
                argonParameters.MaximumInputBytes = source.MaximumInputBytes;
                argonParameters.AssociatedData = associatedData;
                argonParameters.KnownSecret = withIv;

                return legacyAddressRefresh
                    ? Argon2.DeriveLegacyKey(password, salt, argonParameters)
                    : Argon2.DeriveKey(password, salt, argonParameters);
            }
            finally
            {
                argonParameters?.Dispose();
                if (associatedData is not null)
                    CryptographicOperations.ZeroMemory(associatedData);
                if (knownSecret is not null)
                    CryptographicOperations.ZeroMemory(knownSecret);
                if (withIv is not null)
                    CryptographicOperations.ZeroMemory(withIv);
            }
        }
    }
}
