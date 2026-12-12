using System.Buffers.Binary;

using Neotales.Crypto;

namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX Argon2 key derivation function, in the shape the KDBX variant
    /// dictionary stores it.
    /// </summary>
    /// <remarks>
    /// KDBX records Argon2 as a variant dictionary rather than as the parameters
    /// Argon2 itself takes, so this type has two entry points: one that reads a
    /// <see cref="KdbxVariantDictionary"/> out of a header, and one that takes the
    /// parameters directly for a caller that is writing a new database.
    /// <para>
    /// Every parameter is checked against <see cref="KdbxReadOptions"/> before the
    /// derivation runs, because the memory size and the iteration count are read out
    /// of an untrusted file. Memory, lanes and combined work have independent limits.
    /// </para>
    /// </remarks>
    public static class KdbxArgon2
    {
        private static readonly byte[] argon2dUuid = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");

        private static readonly byte[] argon2idUuid = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");

        /// <summary>
        /// Derives a transformed key from the Argon2 parameters in a KDBX variant
        /// dictionary.
        /// </summary>
        /// <param name="parameters">The variant dictionary from the file header.</param>
        /// <param name="password">The 32-byte composite key.</param>
        /// <param name="options">The limits every parameter in <paramref name="parameters"/> is checked against.</param>
        /// <returns>The 32-byte transformed key, which the caller is responsible for clearing.</returns>
        /// <exception cref="KdbxFormatException">
        /// A parameter is missing, has the wrong variant type, names an Argon2
        /// version other than 0x13, gives a memory size that is not a whole number
        /// of kibibytes, or names a KDF UUID that is neither Argon2d nor Argon2id.
        /// </exception>
        /// <exception cref="KdbxFormatException">
        /// A parameter is well formed but exceeds <paramref name="options"/>.
        /// </exception>
        public static byte[] Derive(KdbxVariantDictionary parameters, ReadOnlySpan<byte> password, KdbxReadOptions options)
            => DeriveCore(parameters, password, options, legacyAddress: false);

        /// <summary>
        /// Derives a transformed key from Argon2 parameters supplied directly.
        /// </summary>
        /// <param name="useArgon2id">
        /// <see langword="true"/> for Argon2id, <see langword="false"/> for Argon2d.
        /// KDBX records the choice as a UUID rather than as a flag, and the two are
        /// not interchangeable in a file this library has to read back.
        /// </param>
        /// <param name="password">The 32-byte composite key.</param>
        /// <param name="salt">The salt, which KDBX requires to be non-empty.</param>
        /// <param name="iterations">The number of passes over memory.</param>
        /// <param name="memoryKiB">The memory cost in kibibytes.</param>
        /// <param name="parallelism">The degree of parallelism, which KDBX requires to be at least one.</param>
        /// <param name="options">The limits every parameter is checked against.</param>
        /// <returns>The 32-byte transformed key, which the caller is responsible for clearing.</returns>
        /// <exception cref="KdbxFormatException">
        /// A parameter is zero, the memory cost is below eight kibibytes per degree
        /// of parallelism, or a parameter exceeds <paramref name="options"/>.
        /// </exception>
        public static byte[] Derive(
            bool useArgon2id,
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ulong iterations,
            uint memoryKiB,
            uint parallelism,
            KdbxReadOptions options)
            => DeriveCore(useArgon2id, password, salt, iterations, memoryKiB, parallelism, options, legacyAddress: false, [], []);

        /// <summary>Derives an Argon2id key using the pre-fix address schedule.</summary>
        /// <param name="parameters">The KDF dictionary.</param>
        /// <param name="password">The composite key.</param>
        /// <param name="options">The input limits.</param>
        /// <returns>The compatibility key.</returns>
        internal static byte[] DeriveLegacy(KdbxVariantDictionary parameters, ReadOnlySpan<byte> password, KdbxReadOptions options)
            => DeriveCore(parameters, password, options, legacyAddress: true);

        /// <summary>Derives an Argon2 key with optional KDBX inputs.</summary>
        /// <param name="useArgon2id">Whether to use Argon2id.</param>
        /// <param name="password">The composite key.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="iterations">The iteration count.</param>
        /// <param name="memoryKiB">The memory cost.</param>
        /// <param name="parallelism">The parallelism.</param>
        /// <param name="options">The input limits.</param>
        /// <param name="secret">The optional secret input.</param>
        /// <param name="associatedData">The optional associated data.</param>
        /// <returns>The transformed key.</returns>
        internal static byte[] DeriveWithOptional(
            bool useArgon2id,
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ulong iterations,
            uint memoryKiB,
            uint parallelism,
            KdbxReadOptions options,
            byte[] secret,
            byte[] associatedData)
            => DeriveCore(useArgon2id, password, salt, iterations, memoryKiB, parallelism, options, false, secret, associatedData);

        private static byte[] DeriveCore(KdbxVariantDictionary parameters, ReadOnlySpan<byte> password, KdbxReadOptions options, bool legacyAddress)
        {
            ArgumentNullException.ThrowIfNull(parameters);
            var uuid = GetBytes(parameters, "$UUID", 0x42);
            var salt = GetBytes(parameters, "S", 0x42);
            var iterations = GetUInt64(parameters, "I");
            var memoryBytes = GetUInt64(parameters, "M");
            var parallelism = GetUInt32(parameters, "P");
            var version = GetUInt32(parameters, "V");
            if (version != 0x13 || memoryBytes % 1024 != 0 || memoryBytes / 1024 > uint.MaxValue)
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX Argon2 parameters.");
            var useArgon2id = uuid.AsSpan().SequenceEqual(argon2idUuid);
            if (!useArgon2id && !uuid.AsSpan().SequenceEqual(argon2dUuid))
                throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX KDF UUID.");
            var secret = GetOptionalBytes(parameters, "K");
            var associatedData = GetOptionalBytes(parameters, "A");
            return DeriveCore(useArgon2id, password, salt, iterations, (uint)(memoryBytes / 1024), parallelism, options, legacyAddress, secret, associatedData);
        }

        private static byte[] DeriveCore(
            bool useArgon2id,
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ulong iterations,
            uint memoryKiB,
            uint parallelism,
            KdbxReadOptions options,
            bool legacyAddress,
            byte[] secret,
            byte[] associatedData)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            var maximumMemoryKiB = options.MaxArgon2MemoryBytes / 1024;
            var maximumIterations = checked((int)options.MaxArgon2Iterations);

            if (salt.Length == 0 || iterations == 0 || parallelism == 0 || memoryKiB == 0 ||
                iterations > options.MaxArgon2Iterations ||
                parallelism > options.MaxArgon2Lanes ||
                (iterations != 0 && memoryKiB > options.MaxArgon2WorkKilobytesTimesIterations / iterations) ||
                memoryKiB > maximumMemoryKiB || memoryKiB > int.MaxValue ||
                parallelism > int.MaxValue || memoryKiB < 8UL * parallelism)
            {
                throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "Invalid or excessive Argon2 parameters.");
            }

            using var parameters = new Argon2Parameters
            {
                Variant = useArgon2id ? Argon2Variant.Argon2id : Argon2Variant.Argon2d,
                Iterations = checked((int)iterations),
                MemorySizeKiB = checked((int)memoryKiB),
                DegreeOfParallelism = checked((int)parallelism),
                TagLength = 32,
                MaximumIterations = maximumIterations,
                MaximumMemorySizeKiB = maximumMemoryKiB,
                MaximumTagLength = 32,
                MaximumInputBytes = options.MaxInputBytes,
            };
            parameters.KnownSecret = secret;
            parameters.AssociatedData = associatedData;
            return legacyAddress
                ? Argon2.DeriveLegacyKey(password, salt, parameters)
                : Argon2.DeriveKey(password, salt, parameters);
        }

        private static byte[] GetOptionalBytes(KdbxVariantDictionary parameters, string name)
        {
            if (!parameters.TryGetValue(name, out var value))
                return [];
            if (value.Type != 0x42)
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid Argon2 optional parameter.");
            return value.Data;
        }

        private static byte[] GetBytes(KdbxVariantDictionary parameters, string name, byte type)
        {
            if (!parameters.TryGetValue(name, out var value) || value.Type != type)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, $"Missing or invalid Argon2 parameter '{name}'.");
            }

            return value.Data;
        }

        private static ulong GetUInt64(KdbxVariantDictionary parameters, string name)
        {
            var value = GetBytes(parameters, name, 0x05);
            if (value.Length != 8)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, $"Invalid Argon2 parameter '{name}'.");
            }

            return BinaryPrimitives.ReadUInt64LittleEndian(value);
        }

        private static uint GetUInt32(KdbxVariantDictionary parameters, string name)
        {
            var value = GetBytes(parameters, name, 0x04);
            if (value.Length != 4)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, $"Invalid Argon2 parameter '{name}'.");
            }

            return BinaryPrimitives.ReadUInt32LittleEndian(value);
        }
    }
}
