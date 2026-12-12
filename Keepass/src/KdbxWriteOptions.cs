using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// The cipher that protects a KDBX payload.
    /// </summary>
    public enum KdbxOuterCipher
    {
        /// <summary>
        /// AES-CBC with PKCS#7 padding and a 16-byte initialisation vector. Every KDBX
        /// version supports it, and it is the default.
        /// </summary>
        Aes,

        /// <summary>
        /// ChaCha20 with a 12-byte nonce. KDBX 4.1 and KeePassXC write it by
        /// default, and a KDBX 3 file cannot use it.
        /// </summary>
        ChaCha20,
    }

    /// <summary>
    /// The compression applied to a KDBX payload before it is encrypted.
    /// </summary>
    public enum KdbxCompression
    {
        /// <summary>
        /// No compression. Smaller on a payload that is mostly random-looking
        /// protected values, and the only choice KDBX 3 writers make.
        /// </summary>
        None,

        /// <summary>
        /// gzip, which is what KeePass and KeePassXC write by default.
        /// </summary>
        GZip,
    }

    /// <summary>
    /// The key derivation function that turns a composite key into a transformed key.
    /// </summary>
    public enum KdbxKdf
    {
        /// <summary>
        /// The KDBX AES-KDF: repeated AES-ECB encryption followed by SHA-256. It is
        /// what KDBX 3 uses and what KDBX 4 databases use for compatibility.
        /// </summary>
        Aes,

        /// <summary>
        /// Argon2, in either the Argon2d or the Argon2id variant. It is the KDBX 4
        /// default in KeePassXC and the only memory-hard option here.
        /// </summary>
        Argon2,
    }

    /// <summary>
    /// Which Argon2 variant a KDBX 4 database names.
    /// </summary>
    public enum KdbxArgon2Variant
    {
        /// <summary>
        /// Argon2d, the original variant, which is the one KDBX 4 specified first.
        /// </summary>
        Argon2d,

        /// <summary>
        /// Argon2id, which is what KeePassXC writes by default and what a new
        /// database should use.
        /// </summary>
        Argon2id,
    }

    /// <summary>
    /// The Argon2 parameters a KDBX 4 header records.
    /// </summary>
    /// <remarks>
    /// The defaults are KeePassXC's: 64 MiB of memory, ten iterations, two degrees of
    /// parallelism, Argon2 version 0x13.
    /// </remarks>
    public sealed class KdbxArgon2Options
    {
        /// <summary>
        /// Gets the variant. The default is <see cref="KdbxArgon2Variant.Argon2id"/>.
        /// </summary>
        public KdbxArgon2Variant Variant { get; init; } = KdbxArgon2Variant.Argon2id;

        /// <summary>
        /// Gets the memory cost in kibibytes. The default is 64 MiB, and the value
        /// must be at least eight kibibytes per degree of parallelism.
        /// </summary>
        public int MemoryKiB { get; init; } = 64 * 1024;

        /// <summary>
        /// Gets the number of passes over memory. The default is ten.
        /// </summary>
        public int Iterations { get; init; } = 10;

        /// <summary>
        /// Gets the degree of parallelism. The default is two.
        /// </summary>
        public int Parallelism { get; init; } = 2;

        /// <summary>
        /// Gets the Argon2 version field. The default, and the only value this
        /// library writes or reads, is 0x13.
        /// </summary>
        public uint Version { get; init; } = 0x13;

        /// <summary>
        /// Refuses parameters that Argon2 itself would refuse.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">
        /// The variant is not defined, the memory cost is below one or below eight
        /// per degree of parallelism, the iteration count or parallelism is below
        /// one, or the version is not 0x13.
        /// </exception>
        internal void Validate()
        {
            if (!Enum.IsDefined(this.Variant) || this.MemoryKiB < 1 ||
                this.Iterations < 1 ||
                this.Parallelism < 1 || this.Version != 0x13 ||
                this.MemoryKiB < checked((int)(8UL * (uint)this.Parallelism)))
            {
                throw new ArgumentOutOfRangeException(nameof(KdbxArgon2Options));
            }
        }
    }

    /// <summary>
    /// How a KDBX file is written.
    /// </summary>
    /// <remarks>
    /// These are the choices the format makes on a caller's behalf when a database is
    /// saved. A loaded database remembers the ones it arrived with in
    /// <see cref="KeePassDatabase.SourceWriteOptions"/>. A save without explicit
    /// settings preserves those options and generates fresh random material.
    /// <para>
    /// A fresh <see cref="KeePassDatabase"/> has no source options, so the defaults
    /// here are what a new database gets: AES-CBC, gzip, AES-KDF at 600,000 rounds,
    /// and 1 MiB HMAC blocks.
    /// </para>
    /// </remarks>
    public sealed class KdbxWriteOptions
    {
        private static readonly byte[] aesCipherUuid = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
        private static readonly byte[] chaCha20CipherUuid = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");
        private static readonly byte[] aesKdfUuid = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");
        private static readonly byte[] argon2dUuid = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
        private static readonly byte[] argon2idUuid = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");
        private byte[]? secretKey;
        private byte[]? associatedData;

        /// <summary>
        /// Gets the options a new database is written with when a caller names none.
        /// </summary>
        public static KdbxWriteOptions Default => new();

        /// <summary>Gets or sets the optional Argon2 secret input stored in the public header.</summary>
        /// <remarks>
        /// Values are copied on set and get. The KDBX outer header is unencrypted:
        /// do not use this field as a confidential pepper. Clear returned copies and
        /// set this property to null when its retained copy is no longer needed.
        /// </remarks>
        public byte[]? SecretKey
        {
            get => this.secretKey?.ToArray();
            set
            {
                var replacement = value?.ToArray();
                if (this.secretKey is not null)
                    CryptographicOperations.ZeroMemory(this.secretKey);
                this.secretKey = replacement;
            }
        }

        /// <summary>Gets or sets optional Argon2 associated data in the public header.</summary>
        /// <remarks>Values are copied on set and get; clear returned copies and set null to clear the retained copy.</remarks>
        public byte[]? AssociatedData
        {
            get => this.associatedData?.ToArray();
            set
            {
                var replacement = value?.ToArray();
                if (this.associatedData is not null)
                    CryptographicOperations.ZeroMemory(this.associatedData);
                this.associatedData = replacement;
            }
        }

        /// <summary>
        /// Gets the outer cipher. The default is <see cref="KdbxOuterCipher.Aes"/>.
        /// </summary>
        public KdbxOuterCipher Cipher { get; init; } = KdbxOuterCipher.Aes;

        /// <summary>
        /// Gets the payload compression. The default is <see cref="KdbxCompression.GZip"/>.
        /// </summary>
        public KdbxCompression Compression { get; init; } = KdbxCompression.GZip;

        /// <summary>
        /// Gets the key derivation function. The default is <see cref="KdbxKdf.Aes"/>,
        /// which is what KeePass and every KDBX 3 client expects; a new database
        /// should use <see cref="KdbxKdf.Argon2"/>.
        /// </summary>
        public KdbxKdf Kdf { get; init; } = KdbxKdf.Aes;

        /// <summary>
        /// Gets the AES-KDF round count. The default is 600,000, which is what
        /// KeePass 2 writes and what this library's reader accepts with substantial
        /// headroom. Ignored when <see cref="Kdf"/> is
        /// <see cref="KdbxKdf.Argon2"/>.
        /// </summary>
        public int AesKdfRounds { get; init; } = 600_000;

        /// <summary>
        /// Gets the Argon2 parameters. Required when <see cref="Kdf"/> is
        /// <see cref="KdbxKdf.Argon2"/> and ignored otherwise.
        /// </summary>
        public KdbxArgon2Options? Argon2
        {
            get; init;
        }

        /// <summary>
        /// Gets the HMAC block size in bytes. The default is 1 MiB, which is what the
        /// KDBX 4 specification fixes.
        /// </summary>
        public int HmacBlockBytes { get; init; } = 1024 * 1024;

        /// <summary>
        /// Derives the write options that would reproduce a loaded database's
        /// protection.
        /// </summary>
        /// <param name="header">The header of the loaded database.</param>
        /// <returns>
        /// Options that name the same cipher, compression and key derivation
        /// function, with the same parameters.
        /// </returns>
        /// <exception cref="NotSupportedException">
        /// The header names a cipher, a compression algorithm or a key derivation
        /// function this library does not implement, or its parameters are outside
        /// what this library writes.
        /// </exception>
        public static KdbxWriteOptions From(KdbxOuterHeader header)
        {
            ArgumentNullException.ThrowIfNull(header);
            if (header.IsHashedBlockFormat)
            {
                if (header.TransformSeed is not { Length: 32 } || header.TransformRounds == 0 ||
                    header.TransformRounds > int.MaxValue)
                {
                    throw new NotSupportedException("The KDBX 3 AES-KDF parameters are unsupported.");
                }

                return new KdbxWriteOptions
                {
                    Cipher = header.CipherId.AsSpan().SequenceEqual(aesCipherUuid)
                        ? KdbxOuterCipher.Aes
                        : throw new NotSupportedException("The KDBX 3 cipher is unsupported."),
                    Compression = header.CompressionFlags == 1 ? KdbxCompression.GZip : KdbxCompression.None,
                    Kdf = KdbxKdf.Aes,
                    AesKdfRounds = (int)header.TransformRounds,
                };
            }

            var values = KdbxVariantDictionary.Read(header.KdfParameters, KdbxReadOptions.Default);
            try
            {
                return FromValues(header, values);
            }
            finally
            {
                if (values.TryGetValue("K", out var secret))
                    CryptographicOperations.ZeroMemory(secret.Data);
                if (values.TryGetValue("A", out var associated))
                    CryptographicOperations.ZeroMemory(associated.Data);
            }
        }

        /// <summary>Refuses an option set that could not be written.</summary>
        /// <exception cref="ArgumentOutOfRangeException">A write option is invalid.</exception>
        internal void Validate()
        {
            if (this.Kdf != KdbxKdf.Argon2 && (this.secretKey is { Length: > 0 } || this.associatedData is { Length: > 0 }))
                throw new ArgumentException("Argon2 optional inputs require the Argon2 KDF.");
            if (!Enum.IsDefined(this.Cipher) || !Enum.IsDefined(this.Compression) ||
                !Enum.IsDefined(this.Kdf) || this.AesKdfRounds < 1 || this.HmacBlockBytes < 1)
                throw new ArgumentOutOfRangeException(nameof(KdbxWriteOptions));
            if (this.Kdf == KdbxKdf.Argon2)
            {
                this.Argon2?.Validate();
                if (this.Argon2 is null)
                    throw new ArgumentOutOfRangeException(nameof(this.Argon2));
            }
        }

        private static KdbxWriteOptions FromValues(KdbxOuterHeader header, KdbxVariantDictionary values)
        {
            values.TryGetValue("$UUID", out var uuidValue);
            values.TryGetValue("S", out var seedValue);
            values.TryGetValue("R", out var roundsValue);
            var uuid = uuidValue?.Type == 0x42 ? uuidValue.Data : null;
            var rounds = roundsValue?.Type == 0x05 && roundsValue.Data.Length == 8
                ? BinaryPrimitives.ReadUInt64LittleEndian(roundsValue.Data)
                : 0;
            var cipher = header.CipherId.AsSpan().SequenceEqual(aesCipherUuid)
                ? KdbxOuterCipher.Aes
                : header.CipherId.AsSpan().SequenceEqual(chaCha20CipherUuid)
                    ? KdbxOuterCipher.ChaCha20
                    : throw new NotSupportedException("The KDBX cipher is unsupported.");
            var compression = header.CompressionFlags switch
            {
                0 => KdbxCompression.None,
                1 => KdbxCompression.GZip,
                _ => throw new NotSupportedException("The KDBX compression algorithm is unsupported."),
            };
            if (uuid is not null && uuid.AsSpan().SequenceEqual(aesKdfUuid))
            {
                if (seedValue?.Type != 0x42 || seedValue.Data.Length != 32 || rounds == 0 || rounds > int.MaxValue)
                {
                    throw new NotSupportedException("The KDBX AES-KDF parameters are unsupported.");
                }

                return new KdbxWriteOptions
                {
                    Cipher = cipher,
                    Compression = compression,
                    Kdf = KdbxKdf.Aes,
                    AesKdfRounds = (int)rounds,
                };
            }

            var variant = uuid?.AsSpan().SequenceEqual(argon2idUuid) == true
                ? KdbxArgon2Variant.Argon2id
                : uuid?.AsSpan().SequenceEqual(argon2dUuid) == true
                    ? KdbxArgon2Variant.Argon2d
                    : throw new NotSupportedException("The KDBX KDF is unsupported.");
            var salt = seedValue?.Type == 0x42 ? seedValue.Data : null;
            if (salt is null || salt.Length != 32)
            {
                throw new NotSupportedException("The KDBX Argon2 salt is unsupported.");
            }

            var iterations = ReadUInt64(values, "I");
            var memoryBytes = ReadUInt64(values, "M");
            var parallelism = ReadUInt32(values, "P");
            var version = ReadUInt32(values, "V");
            values.TryGetValue("K", out var secret);
            values.TryGetValue("A", out var associated);
            if ((secret is not null && secret.Type != 0x42) || (associated is not null && associated.Type != 0x42))
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid Argon2 optional parameter.");
            if (memoryBytes % 1024 != 0 || memoryBytes / 1024 > int.MaxValue)
            {
                throw new NotSupportedException("The KDBX Argon2 parameters are unsupported.");
            }

            var result = new KdbxWriteOptions
            {
                Cipher = cipher,
                Compression = compression,
                Kdf = KdbxKdf.Argon2,
                Argon2 = new KdbxArgon2Options
                {
                    Variant = variant,
                    MemoryKiB = checked((int)(memoryBytes / 1024)),
                    Iterations = checked((int)iterations),
                    Parallelism = checked((int)parallelism),
                    Version = version,
                },
            };
            try
            {
                result.SecretKey = secret?.Data;
                result.AssociatedData = associated?.Data;
                return result;
            }
            catch
            {
                result.SecretKey = null;
                result.AssociatedData = null;
                throw;
            }
        }

        private static ulong ReadUInt64(KdbxVariantDictionary values, string name)
        {
            if (!values.TryGetValue(name, out var value) || value.Type != 0x05 || value.Data.Length != 8)
            {
                throw new NotSupportedException($"The KDBX Argon2 parameter '{name}' is unsupported.");
            }

            return BinaryPrimitives.ReadUInt64LittleEndian(value.Data);
        }

        private static uint ReadUInt32(KdbxVariantDictionary values, string name)
        {
            if (!values.TryGetValue(name, out var value) || value.Type != 0x04 || value.Data.Length != 4)
            {
                throw new NotSupportedException($"The KDBX Argon2 parameter '{name}' is unsupported.");
            }

            return BinaryPrimitives.ReadUInt32LittleEndian(value.Data);
        }
    }
}
