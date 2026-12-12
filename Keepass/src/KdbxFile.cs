using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass
{

    /// <summary>
    /// Reads and writes whole KDBX databases: header, key derivation, block
    /// framing, encryption, compression, and the inner header and XML document
    /// inside.
    /// </summary>
    /// <remarks>
    /// This is the entry point a caller uses, and it is the only type that composes
    /// the rest. Two properties of it are worth stating plainly.
    /// <para>
    /// First, a loaded database is disposable and should be in a <c>using</c>: it
    /// holds the secrets, and disposing it is what wipes them.
    /// </para>
    /// <para>
    /// Second, every buffer holding key material, a seed, a derived key or decrypted
    /// plaintext on the load, save and HMAC paths is cleared before the method
    /// returns, including on the failure paths. A buffer that survives a refusal is
    /// a defect, and there is a test for each one.
    /// </para>
    /// </remarks>
    public static partial class KdbxFile
    {
        private const uint Signature1 = 0x9AA2D903;
        private const uint Signature2 = 0xB54BFB67;
        private const uint Version41 = 0x00040001;
        private const int BlockSize = 1024 * 1024;
        private static readonly byte[] chaCha20CipherUuid = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");
        private static readonly byte[] aesCipherUuid = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
        private static readonly byte[] aesKdfUuid = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");
        private static readonly byte[] argon2dUuid = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
        private static readonly byte[] argon2idUuid = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");

        /// <summary>
        /// Writes a database with a master password, using the default write options
        /// with a named AES-KDF round count.
        /// </summary>
        /// <param name="database">The database to write.</param>
        /// <param name="destination">Where the KDBX file is written.</param>
        /// <param name="password">The master password to protect the new file with.</param>
        /// <param name="transformRounds">An explicit AES-KDF round count, or null to preserve loaded options.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the file has been written.</returns>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database holds data that cannot be written losslessly, or the write
        /// options do not validate.
        /// </exception>
        public static async Task SaveAsync(
            KeePassDatabase database,
            Stream destination,
            ReadOnlyMemory<char> password,
            int? transformRounds = null,
            CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsync(database, destination, credentials, transformRounds, cancellationToken);
        }

        /// <summary>
        /// Writes a database with a master password, using explicit write options.
        /// </summary>
        /// <param name="database">The database to write.</param>
        /// <param name="destination">Where the KDBX file is written.</param>
        /// <param name="password">The master password to protect the new file with.</param>
        /// <param name="options">The write options, or null to preserve loaded options.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the file has been written.</returns>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database holds data that cannot be written losslessly, or the write
        /// options do not validate.
        /// </exception>
        public static async Task SaveAsync(
            KeePassDatabase database,
            Stream destination,
            ReadOnlyMemory<char> password,
            KdbxWriteOptions? options,
            CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsync(database, destination, credentials, options, cancellationToken);
        }

        /// <summary>
        /// Writes a database with a master password and a key file, using the default
        /// write options with a named AES-KDF round count.
        /// </summary>
        /// <param name="database">The database to write.</param>
        /// <param name="destination">Where the KDBX file is written.</param>
        /// <param name="credentials">The password and any key file to protect the new file with.</param>
        /// <param name="transformRounds">An explicit AES-KDF round count, or null to preserve loaded options.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the file has been written.</returns>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database holds data that cannot be written losslessly, or the write
        /// options do not validate.
        /// </exception>
        public static Task SaveAsync(
            KeePassDatabase database,
            Stream destination,
            KdbxCredentials credentials,
            int? transformRounds = null,
            CancellationToken cancellationToken = default)
        {
            return SaveAsync(
                database,
                destination,
                credentials,
                transformRounds.HasValue ? new KdbxWriteOptions { AesKdfRounds = transformRounds.Value } : null,
                cancellationToken);
        }

        /// <summary>
        /// Writes a database, choosing the cipher, compression and key derivation
        /// function from the options.
        /// </summary>
        /// <param name="database">The database to write.</param>
        /// <param name="destination">Where the KDBX file is written.</param>
        /// <param name="credentials">The password and any key file to protect the new file with.</param>
        /// <param name="options">
        /// Explicit options override the loaded protection. Null preserves the loaded
        /// settings, or uses defaults for a new database. A fresh salt is generated.
        /// </param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>A task that completes when the file has been written.</returns>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is not writable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The database holds data that cannot be written losslessly, the write
        /// options do not validate, or the KDF is Argon2 with no parameters.
        /// </exception>
        public static async Task SaveAsync(
            KeePassDatabase database,
            Stream destination,
            KdbxCredentials credentials,
            KdbxWriteOptions? options,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(database);
            ArgumentNullException.ThrowIfNull(destination);
            ArgumentNullException.ThrowIfNull(credentials);
            options ??= database.SourceWriteOptions ?? KdbxWriteOptions.Default;
            if (!destination.CanWrite)
                throw new ArgumentException("The destination stream is not writable.", nameof(destination));
            if (!database.FormatState.CanSaveLosslessly)
            {
                throw new KdbxFormatException(
                    KdbxFailureKind.Unsupported,
                    "The KDBX document contains data that cannot be saved losslessly.");
            }

            options.Validate();
            cancellationToken.ThrowIfCancellationRequested();
            KdbxXmlTreeCodec.PrepareAttachmentReferences(database);

            byte[]? masterSeed = null;
            byte[]? transformSeed = null;
            byte[]? iv = null;
            byte[]? innerKey = null;
            byte[]? header = null;
            byte[]? transformed = null;
            byte[]? cipherKey = null;
            byte[]? baseHmacKey = null;
            byte[]? headerHmac = null;
            byte[]? compositeKey = null;
            byte[]? secretKey = null;
            byte[]? associatedData = null;
            try
            {
                secretKey = options.SecretKey;
                associatedData = options.AssociatedData;
                masterSeed = RandomNumberGenerator.GetBytes(32);
                transformSeed = RandomNumberGenerator.GetBytes(32);
                iv = RandomNumberGenerator.GetBytes(
                    options.Cipher == KdbxOuterCipher.Aes ? 16 : 12);
                innerKey = RandomNumberGenerator.GetBytes(32);
                Track(masterSeed);
                Track(transformSeed);
                Track(iv);
                Track(innerKey);
                header = CreateHeader(masterSeed, transformSeed, iv, options, secretKey, associatedData);
                Track(header);
                compositeKey = await credentials.CreateCompositeKeyAsync(cancellationToken);
                Track(compositeKey);
                if (options.Kdf == KdbxKdf.Argon2)
                {
                    var argon2 = options.Argon2
                        ?? throw new ArgumentOutOfRangeException(nameof(options.Argon2));
                    transformed = KdbxArgon2.DeriveWithOptional(
                        argon2.Variant == KdbxArgon2Variant.Argon2id,
                        compositeKey,
                        transformSeed,
                        (ulong)argon2.Iterations,
                        checked((uint)argon2.MemoryKiB),
                        checked((uint)argon2.Parallelism),
                        KdbxReadOptions.Default,
                        secretKey ?? [],
                        associatedData ?? []);
                }
                else
                {
                    transformed = TransformKey(compositeKey, transformSeed, (ulong)options.AesKdfRounds);
                }

                Track(transformed);
                cipherKey = Sha256Concat(masterSeed, transformed);
                Track(cipherKey);
                baseHmacKey = Sha512Concat(masterSeed, transformed, [1]);
                Track(baseHmacKey);
                var headerHash = Sha256(header);
                var headerHmacKey = Sha512Concat(UInt64Bytes(ulong.MaxValue), baseHmacKey);
                Track(headerHmacKey);
                try
                {
                    headerHmac = Hmac(headerHmacKey, header);
                    Track(headerHmac);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(headerHmacKey);
                }

                await destination.WriteAsync(header, cancellationToken);
                await destination.WriteAsync(headerHash, cancellationToken);
                await destination.WriteAsync(headerHmac, cancellationToken);
                using var hmacBlocks = KdbxHmacBlocks.CreateWriteStream(destination, baseHmacKey, options.HmacBlockBytes);
                await WriteEncryptedPayloadAsync(database, innerKey, cipherKey, iv, options, hmacBlocks, cancellationToken);
                await hmacBlocks.CompleteAsync(cancellationToken);
            }
            finally
            {
                if (secretKey is not null)
                    CryptographicOperations.ZeroMemory(secretKey);
                if (associatedData is not null)
                    CryptographicOperations.ZeroMemory(associatedData);
                if (masterSeed is not null)
                    CryptographicOperations.ZeroMemory(masterSeed);
                if (transformSeed is not null)
                    CryptographicOperations.ZeroMemory(transformSeed);
                if (iv is not null)
                    CryptographicOperations.ZeroMemory(iv);
                if (innerKey is not null)
                    CryptographicOperations.ZeroMemory(innerKey);
                if (header is not null)
                    CryptographicOperations.ZeroMemory(header);
                if (transformed is not null)
                    CryptographicOperations.ZeroMemory(transformed);
                if (cipherKey is not null)
                    CryptographicOperations.ZeroMemory(cipherKey);
                if (baseHmacKey is not null)
                    CryptographicOperations.ZeroMemory(baseHmacKey);
                if (headerHmac is not null)
                    CryptographicOperations.ZeroMemory(headerHmac);
                if (compositeKey is not null)
                    CryptographicOperations.ZeroMemory(compositeKey);
            }
        }

        /// <summary>
        /// Reads a database protected by a master password, under the default limits.
        /// </summary>
        /// <param name="source">The KDBX file.</param>
        /// <param name="password">The master password.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>
        /// The database, which the caller is responsible for disposing.
        /// </returns>
        /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The file is damaged, uses something this library does not implement, or
        /// asks for more than <see cref="KdbxReadOptions.Default"/> allows.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// The password is wrong, or the file has been altered.
        /// </exception>
        public static async Task<KeePassDatabase> LoadAsync(Stream source, ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            return await LoadAsync(source, credentials, KdbxReadOptions.Default, cancellationToken);
        }

        /// <summary>
        /// Reads a database protected by a master password, under explicit limits.
        /// </summary>
        /// <param name="source">The KDBX file.</param>
        /// <param name="password">The master password.</param>
        /// <param name="options">The limits the file is read under.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The database, which the caller is responsible for disposing.</returns>
        /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The file is damaged, uses something this library does not implement, or
        /// asks for more than <paramref name="options"/> allows.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// The password is wrong, or the file has been altered.
        /// </exception>
        public static async Task<KeePassDatabase> LoadAsync(
            Stream source,
            ReadOnlyMemory<char> password,
            KdbxReadOptions options,
            CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            return await LoadAsync(source, credentials, options, cancellationToken);
        }

        /// <summary>
        /// Reads a database with a password and any key file, under the default
        /// limits.
        /// </summary>
        /// <param name="source">The KDBX file.</param>
        /// <param name="credentials">The master password and any key file.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>The database, which the caller is responsible for disposing.</returns>
        /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The file is damaged, uses something this library does not implement, or
        /// asks for more than <see cref="KdbxReadOptions.Default"/> allows.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// A credential is wrong, or the file has been altered.
        /// </exception>
        public static Task<KeePassDatabase> LoadAsync(Stream source, KdbxCredentials credentials, CancellationToken cancellationToken = default)
        {
            return LoadAsync(source, credentials, KdbxReadOptions.Default, cancellationToken);
        }

        /// <summary>
        /// Reads a database, verifying the header hash, the header HMAC and every
        /// block's HMAC before handing any plaintext back.
        /// </summary>
        /// <param name="source">The KDBX file.</param>
        /// <param name="credentials">The master password and any key file.</param>
        /// <param name="options">
        /// The limits the file is read under. Every length, round count, iteration
        /// count, memory cost and block size in the file is checked against these
        /// before the work it asks for begins.
        /// </param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>
        /// The database, which the caller is responsible for disposing. Its
        /// <see cref="KeePassDatabase.SourceWriteOptions"/> names the protection the
        /// file arrived with.
        /// </returns>
        /// <exception cref="ArgumentException"><paramref name="source"/> is not readable.</exception>
        /// <exception cref="KdbxFormatException">
        /// The file is damaged, uses a cipher, KDF, inner stream or compression
        /// algorithm this library does not implement, or asks for more than
        /// <paramref name="options"/> allows.
        /// </exception>
        /// <exception cref="NotSupportedException">
        /// The file's compression algorithm is not one of the two the format defines.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// A credential is wrong, the header hash or HMAC does not verify, or a
        /// payload block's HMAC does not verify.
        /// </exception>
        public static async Task<KeePassDatabase> LoadAsync(
            Stream source,
            KdbxCredentials credentials,
            KdbxReadOptions options,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(credentials);
            ArgumentNullException.ThrowIfNull(options);
            if (!source.CanRead)
                throw new ArgumentException("The source stream is not readable.", nameof(source));
            options.Validate();
            cancellationToken.ThrowIfCancellationRequested();
            if (source.CanSeek && source.Length - source.Position > options.MaxInputBytes)
            {
                throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX input exceeds the configured limit.");
            }

            using var input = new KdbxCountingReadStream(source, options.MaxInputBytes);
            var header = await ReadHeaderAsync(input, options, cancellationToken);
            var headerBytes = header.RawBytes;
            byte[]? transformed = null;
            byte[]? cipherKey = null;
            byte[]? baseHmacKey = null;
            byte[]? headerHash = null;
            byte[]? headerHmac = null;
            byte[]? compositeKey = null;
            try
            {
                if (header.IsHashedBlockFormat && header.TransformRounds > options.MaxKdfRounds)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX AES-KDF rounds exceed the configured limit.");
                compositeKey = await credentials.CreateCompositeKeyAsync(cancellationToken);
                Track(compositeKey);
                if (header.IsHashedBlockFormat)
                {
                    var transformSeed = header.TransformSeed
                        ?? throw new KdbxFormatException(
                            KdbxFailureKind.Malformed,
                            "Missing KDBX 3 transform seed.");
                    transformed = KdbxAes.TransformKey(compositeKey, transformSeed, header.TransformRounds);
                }
                else
                {
                    transformed = TransformKey(compositeKey, header.KdfParameters, options);
                }

                Track(transformed);
                cipherKey = Sha256Concat(header.MasterSeed, transformed);
                Track(cipherKey);
                if (header.IsHashedBlockFormat)
                {
                    CryptographicOperations.ZeroMemory(compositeKey);
                    return await LoadHashedBlockDatabaseAsync(
                        input,
                        header,
                        cipherKey,
                        options,
                        cancellationToken);
                }

                headerHash = new byte[32];
                headerHmac = new byte[32];
                await ReadExactlyAsync(input, headerHash, cancellationToken);
                await ReadExactlyAsync(input, headerHmac, cancellationToken);
                if (!CryptographicOperations.FixedTimeEquals(Sha256(headerBytes), headerHash))
                {
                    throw new CryptographicException("KDBX header hash validation failed.");
                }

                baseHmacKey = Sha512Concat(header.MasterSeed, transformed, [1]);
                Track(baseHmacKey);
                byte[]? headerHmacKey = null;
                try
                {
                    headerHmacKey = Sha512Concat(UInt64Bytes(ulong.MaxValue), baseHmacKey);
                    Track(headerHmacKey);
                    byte[]? expectedHeaderHmac = null;
                    try
                    {
                        expectedHeaderHmac = Hmac(headerHmacKey, headerBytes);
                        Track(expectedHeaderHmac);
                        if (!CryptographicOperations.FixedTimeEquals(expectedHeaderHmac, headerHmac))
                        {
                            var values = KdbxVariantDictionary.Read(header.KdfParameters, options);
                            if (!values.TryGetValue("$UUID", out var uuid) || !uuid.Data.AsSpan().SequenceEqual(argon2idUuid))
                            {
                                if (values.TryGetValue("K", out var unusedSecret))
                                    CryptographicOperations.ZeroMemory(unusedSecret.Data);
                                if (values.TryGetValue("A", out var unusedAssociated))
                                    CryptographicOperations.ZeroMemory(unusedAssociated.Data);
                                throw new CryptographicException("KDBX header HMAC validation failed.");
                            }

                            byte[]? legacyTransformed = null;
                            byte[]? legacyCipherKey = null;
                            byte[]? legacyBaseKey = null;
                            byte[]? legacyHeaderKey = null;
                            byte[]? legacyHmac = null;
                            try
                            {
                                legacyTransformed = KdbxArgon2.DeriveLegacy(values, compositeKey, options);
                                Track(legacyTransformed);
                                legacyCipherKey = Sha256Concat(header.MasterSeed, legacyTransformed);
                                Track(legacyCipherKey);
                                legacyBaseKey = Sha512Concat(header.MasterSeed, legacyTransformed, [1]);
                                Track(legacyBaseKey);
                                legacyHeaderKey = Sha512Concat(UInt64Bytes(ulong.MaxValue), legacyBaseKey);
                                Track(legacyHeaderKey);
                                legacyHmac = Hmac(legacyHeaderKey, headerBytes);
                                Track(legacyHmac);
                                if (!CryptographicOperations.FixedTimeEquals(legacyHmac, headerHmac))
                                    throw new CryptographicException("KDBX header HMAC validation failed.");
                                CryptographicOperations.ZeroMemory(cipherKey);
                                cipherKey = legacyCipherKey;
                                legacyCipherKey = null;
                                CryptographicOperations.ZeroMemory(baseHmacKey);
                                baseHmacKey = legacyBaseKey;
                                legacyBaseKey = null;
                            }
                            finally
                            {
                                if (values.TryGetValue("K", out var legacySecret))
                                    CryptographicOperations.ZeroMemory(legacySecret.Data);
                                if (values.TryGetValue("A", out var legacyAssociated))
                                    CryptographicOperations.ZeroMemory(legacyAssociated.Data);
                                if (legacyHmac is not null)
                                    CryptographicOperations.ZeroMemory(legacyHmac);
                                if (legacyHeaderKey is not null)
                                    CryptographicOperations.ZeroMemory(legacyHeaderKey);
                                if (legacyBaseKey is not null)
                                    CryptographicOperations.ZeroMemory(legacyBaseKey);
                                if (legacyCipherKey is not null)
                                    CryptographicOperations.ZeroMemory(legacyCipherKey);
                                if (legacyTransformed is not null)
                                    CryptographicOperations.ZeroMemory(legacyTransformed);
                            }
                        }
                    }
                    finally
                    {
                        if (expectedHeaderHmac is not null)
                            CryptographicOperations.ZeroMemory(expectedHeaderHmac);
                    }

                    CryptographicOperations.ZeroMemory(compositeKey);
                    using var blocks = KdbxHmacBlocks.CreateReadStream(input, baseHmacKey, options);
                    Aes? aes = null;
                    Stream decrypted;
                    if (header.CipherId.AsSpan().SequenceEqual(aesCipherUuid))
                    {
                        aes = Aes.Create();
                        aes.Key = cipherKey;
                        aes.IV = header.EncryptionIv;
                        aes.Mode = CipherMode.CBC;
                        aes.Padding = PaddingMode.PKCS7;
                        decrypted = new CryptoStream(
                            blocks,
                            aes.CreateDecryptor(),
                            CryptoStreamMode.Read,
                            leaveOpen: false);
                    }
                    else
                    {
                        decrypted = new KdbxChaCha20ReadStream(
                            blocks,
                            KdbxChaCha20.CreateOuter(cipherKey, header.EncryptionIv));
                    }

                    try
                    {
                        Stream payload = decrypted;
                        GZipStream? gzip = null;
                        if (header.CompressionFlags == 1)
                        {
                            gzip = new GZipStream(
                                decrypted,
                                CompressionMode.Decompress,
                                leaveOpen: true);
                            payload = gzip;
                        }
                        else if (header.CompressionFlags != 0)
                        {
                            throw new NotSupportedException(
                                "The KDBX compression algorithm is unsupported.");
                        }

                        try
                        {
                            using var bounded = new KdbxCountingReadStream(
                                payload,
                                options.MaxDecompressedBytes,
                                "The KDBX payload exceeds the configured decompression limit.");
                            return await ParsePayloadAsync(
                                bounded,
                                header,
                                options,
                                cancellationToken);
                        }
                        finally
                        {
                            gzip?.Dispose();
                        }
                    }
                    finally
                    {
                        decrypted.Dispose();
                        aes?.Dispose();
                    }
                }
                finally
                {
                    if (headerHmacKey is not null)
                        CryptographicOperations.ZeroMemory(headerHmacKey);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(header.RawBytes);
                CryptographicOperations.ZeroMemory(header.KdfParameters);
                if (compositeKey is not null)
                    CryptographicOperations.ZeroMemory(compositeKey);
                if (headerHash is not null)
                    CryptographicOperations.ZeroMemory(headerHash);
                if (headerHmac is not null)
                    CryptographicOperations.ZeroMemory(headerHmac);
                if (transformed is not null)
                    CryptographicOperations.ZeroMemory(transformed);
                if (cipherKey is not null)
                    CryptographicOperations.ZeroMemory(cipherKey);
                if (baseHmacKey is not null)
                    CryptographicOperations.ZeroMemory(baseHmacKey);
            }
        }

        /// <summary>
        /// Writes one HMAC-framed block, for a test that exercises the framing
        /// without a whole database.
        /// </summary>
        /// <param name="stream">Where the block is written.</param>
        /// <param name="index">The block's zero-based index.</param>
        /// <param name="block">The block contents; empty for the terminal block.</param>
        /// <param name="baseKey">The 64-byte base key.</param>
        /// <param name="token">Cancels the write.</param>
        /// <returns>A task that completes when the block has been written.</returns>
        internal static Task WriteBlockForTestingAsync(
            Stream stream,
            ulong index,
            ReadOnlyMemory<byte> block,
            byte[] baseKey,
            CancellationToken token)
        {
            return WriteBlockAsync(stream, index, block, baseKey, token);
        }

        /// <summary>
        /// Verifies and unframes a whole HMAC-framed buffer, for a test that
        /// exercises the framing without a whole database.
        /// </summary>
        /// <param name="input">The framed bytes.</param>
        /// <param name="baseKey">The 64-byte base key.</param>
        /// <param name="options">The limit each block's declared length is checked against.</param>
        /// <returns>The concatenated block contents.</returns>
        internal static byte[] ReadBlocksForTesting(
            ReadOnlySpan<byte> input,
            byte[] baseKey,
            KdbxReadOptions options)
        {
            return ReadBlocks(input, baseKey, options);
        }

        private static async Task<KeePassDatabase> LoadHashedBlockDatabaseAsync(
            Stream input,
            KdbxOuterHeader header,
            byte[] cipherKey,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            if (!header.CipherId.AsSpan().SequenceEqual(aesCipherUuid) ||
                header.EncryptionIv.Length != 16 ||
                header.StreamStartBytes is not { Length: 32 } ||
                header.ProtectedStreamKey is null ||
                header.InnerRandomStreamId is null)
            {
                throw new NotSupportedException(
                    "KDBX 3 files require AES-CBC and a complete inner-stream header.");
            }

            using var aes = Aes.Create();
            aes.Key = cipherKey;
            aes.IV = header.EncryptionIv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            await using var decrypted = new CryptoStream(input, aes.CreateDecryptor(), CryptoStreamMode.Read, leaveOpen: true);
            var start = new byte[32];
            await ReadExactlyAsync(decrypted, start, cancellationToken);
            if (!CryptographicOperations.FixedTimeEquals(start, header.StreamStartBytes))
            {
                throw new CryptographicException(
                    "KDBX stream-start verification failed.");
            }

            await using var hashed = KdbxHashedBlocks.CreateReadStream(decrypted, options);
            Stream payload = hashed;
            GZipStream? gzip = null;
            if (header.CompressionFlags == 1)
            {
                gzip = new GZipStream(hashed, CompressionMode.Decompress, leaveOpen: true);
                payload = gzip;
            }
            else if (header.CompressionFlags != 0)
            {
                throw new NotSupportedException(
                    "The KDBX compression algorithm is unsupported.");
            }

            try
            {
                using var bounded = new KdbxCountingReadStream(
                    payload,
                    options.MaxDecompressedBytes,
                    "The KDBX payload exceeds the configured decompression limit.");
                var database = await ParseXmlDatabaseAsync(
                    bounded,
                    header,
                    options,
                    (KdbxInnerRandomStreamId)header.InnerRandomStreamId.Value,
                    header.ProtectedStreamKey,
                    cancellationToken);
                database.FormatState.InnerRandomStreamId =
                    (KdbxInnerRandomStreamId)header.InnerRandomStreamId.Value;
                return database;
            }
            finally
            {
                gzip?.Dispose();
                CryptographicOperations.ZeroMemory(start);
            }
        }

        private static async Task<KeePassDatabase> ParseXmlDatabaseAsync(
            Stream xml,
            KdbxOuterHeader header,
            KdbxReadOptions options,
            KdbxInnerRandomStreamId innerStreamId,
            ReadOnlyMemory<byte> innerKey,
            CancellationToken cancellationToken)
        {
            var database = new KeePassDatabase();
            using var reader = KdbxXml.CreateReader(xml, options);
            using var innerStream = KdbxInnerStream.Create(innerStreamId, innerKey.Span);
            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", cancellationToken);
            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType != System.Xml.XmlNodeType.Element || reader.Depth != 1)
                {
                    continue;
                }

                if (reader.Name == "Meta")
                {
                    database.Meta = await KdbxXmlMetaCodec.ReadForDatabaseAsync(reader, database, innerStream, options, cancellationToken);
                }
                else if (reader.Name == "Root")
                {
                    await KdbxXmlTreeCodec.ReadRootAsync(reader, database, innerStream, options, cancellationToken);
                }
                else
                {
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX XML document element.");
                }
            }

            for (var index = 0; index < database.Meta.LegacyBinaries.Count; index++)
                database.BinaryPool.Add(database.Meta.LegacyBinaries[index].Span, database.Meta.LegacyBinaryIsProtected(index));
            KdbxXmlTreeCodec.ResolveLegacyAttachmentReferences(database);
            database.SourceWriteOptions = KdbxWriteOptions.From(header);
            return database;
        }

        private static byte[] CreateHeader(byte[] masterSeed, byte[] transformSeed, byte[] iv, KdbxWriteOptions options, byte[]? secretKey, byte[]? associatedData)
        {
            using var stream = new MemoryStream(checked(512 + (secretKey?.Length ?? 0) + (associatedData?.Length ?? 0)));
            try
            {
                return CreateHeaderCore(stream, masterSeed, transformSeed, iv, options, secretKey, associatedData);
            }
            finally
            {
                if (stream.TryGetBuffer(out var buffer))
                    CryptographicOperations.ZeroMemory(buffer.AsSpan());
            }
        }

        private static byte[] CreateHeaderCore(MemoryStream stream, byte[] masterSeed, byte[] transformSeed, byte[] iv, KdbxWriteOptions options, byte[]? secretKey, byte[]? associatedData)
        {
            WriteUInt32(stream, Signature1);
            WriteUInt32(stream, Signature2);
            WriteUInt32(stream, Version41);
            var cipher = options.Cipher == KdbxOuterCipher.Aes
                ? aesCipherUuid
                : chaCha20CipherUuid;
            var compression = options.Compression == KdbxCompression.GZip ? 1u : 0u;
            WriteField(stream, 2, cipher);
            WriteField(stream, 3, UInt32Bytes(compression));
            WriteField(stream, 4, masterSeed);
            WriteField(stream, 7, iv);
            KdbxVariantDictionary kdf;
            if (options.Kdf == KdbxKdf.Aes)
            {
                kdf = new KdbxVariantDictionary
                {
                    ["$UUID"] = new(0x42, aesKdfUuid),
                    ["S"] = new(0x42, transformSeed),
                    ["R"] = new(0x05, UInt64Bytes((ulong)options.AesKdfRounds)),
                };
            }
            else
            {
                var argon2 = options.Argon2
                    ?? throw new ArgumentOutOfRangeException(nameof(options.Argon2));
                kdf = new KdbxVariantDictionary
                {
                    ["$UUID"] = new(0x42, GetArgon2Uuid(argon2.Variant)),
                    ["S"] = new(0x42, transformSeed),
                    ["I"] = new(0x05, UInt64Bytes((ulong)argon2.Iterations)),
                    ["M"] = new(0x05, UInt64Bytes((ulong)argon2.MemoryKiB * 1024)),
                    ["P"] = new(0x04, UInt32Bytes((uint)argon2.Parallelism)),
                    ["V"] = new(0x04, UInt32Bytes(argon2.Version)),
                };
                if (secretKey is { Length: > 0 })
                    kdf["K"] = new(0x42, secretKey);
                if (associatedData is { Length: > 0 })
                    kdf["A"] = new(0x42, associatedData);
            }

            var encodedKdf = kdf.Write();
            try
            {
                WriteField(stream, 11, encodedKdf);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encodedKdf);
            }

            WriteField(stream, 0, [13, 10, 13, 10]);
            return stream.ToArray();
        }

        private static byte[] GetArgon2Uuid(KdbxArgon2Variant variant)
        {
            return variant == KdbxArgon2Variant.Argon2id ? argon2idUuid : argon2dUuid;
        }

        private static async Task<KdbxOuterHeader> ReadHeaderAsync(Stream source, KdbxReadOptions options, CancellationToken cancellationToken)
        {
            var segments = new List<byte[]>();
            byte[]? combined = null;
            try
            {
                var prefix = new byte[12];
                segments.Add(prefix);
                Track(prefix);
                await ReadExactlyAsync(source, prefix, cancellationToken);
                var total = prefix.Length;
                var version = BinaryPrimitives.ReadUInt32LittleEndian(prefix.AsSpan(8));
                var lengthWidth = (version >> 16) >= 4 ? 4 : 2;
                while (true)
                {
                    var fieldPrefix = new byte[1 + lengthWidth];
                    segments.Add(fieldPrefix);
                    Track(fieldPrefix);
                    await ReadExactlyAsync(source, fieldPrefix, cancellationToken);
                    var length = lengthWidth == 4
                        ? BinaryPrimitives.ReadInt32LittleEndian(fieldPrefix.AsSpan(1))
                        : BinaryPrimitives.ReadUInt16LittleEndian(fieldPrefix.AsSpan(1));
                    if (length < 0 || length > options.MaxHeaderBytes ||
                        total > options.MaxHeaderBytes - fieldPrefix.Length - length)
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX outer header field length.");
                    total += fieldPrefix.Length + length;
                    var value = new byte[length];
                    segments.Add(value);
                    Track(value);
                    await ReadExactlyAsync(source, value, cancellationToken);
                    if (fieldPrefix[0] == 0)
                        break;
                }

                combined = new byte[total];
                Track(combined);
                var offset = 0;
                foreach (var segment in segments)
                {
                    segment.CopyTo(combined, offset);
                    offset += segment.Length;
                }

                var outer = KdbxOuterHeader.Read(combined, options, out _);
                try
                {
                    Track(outer.RawBytes);
                    Track(outer.KdfParameters);
                    if ((!outer.CipherId.AsSpan().SequenceEqual(aesCipherUuid) &&
                         !outer.CipherId.AsSpan().SequenceEqual(chaCha20CipherUuid)) ||
                        outer.MasterSeed.Length != 32 ||
                        (outer.CipherId.AsSpan().SequenceEqual(aesCipherUuid) && outer.EncryptionIv.Length != 16) ||
                        (outer.CipherId.AsSpan().SequenceEqual(chaCha20CipherUuid) && outer.EncryptionIv.Length != 12))
                        throw new NotSupportedException("This KDBX cipher or header is unsupported.");
                    return outer;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(outer.RawBytes);
                    CryptographicOperations.ZeroMemory(outer.KdfParameters);
                    throw;
                }
            }
            finally
            {
                if (combined is not null)
                    CryptographicOperations.ZeroMemory(combined);
                foreach (var segment in segments)
                    CryptographicOperations.ZeroMemory(segment);
            }
        }

        private static (byte[] seed, ulong rounds) ReadAesKdf(byte[] dictionary, KdbxReadOptions options)
        {
            var values = KdbxVariantDictionary.Read(dictionary, options);
            try
            {
                values.TryGetValue("$UUID", out var uuidValue);
                values.TryGetValue("S", out var seedValue);
                values.TryGetValue("R", out var roundsValue);
                var uuid = uuidValue?.Type == 0x42 ? uuidValue.Data : null;
                var seed = seedValue?.Type == 0x42 ? seedValue.Data : null;
                var rounds = roundsValue?.Type == 0x05 && roundsValue.Data.Length == 8
                    ? BinaryPrimitives.ReadUInt64LittleEndian(roundsValue.Data)
                    : 0;
                if (uuid is null || !uuid.AsSpan().SequenceEqual(aesKdfUuid) || seed?.Length != 32 || rounds == 0)
                    throw new NotSupportedException("Only AES-KDF KDBX files are supported.");
                if (rounds > options.MaxKdfRounds)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX AES-KDF rounds exceed the configured limit.");
                return (seed, rounds);
            }
            finally
            {
                if (values.TryGetValue("K", out var secret))
                    CryptographicOperations.ZeroMemory(secret.Data);
                if (values.TryGetValue("A", out var associated))
                    CryptographicOperations.ZeroMemory(associated.Data);
            }
        }

        private static byte[] TransformKey(ReadOnlySpan<byte> composite, byte[] dictionary, KdbxReadOptions options)
        {
            var values = KdbxVariantDictionary.Read(dictionary, options);
            try
            {
                if (values.TryGetValue("$UUID", out var uuid) && uuid.Data.AsSpan().SequenceEqual(aesKdfUuid))
                {
                    var (seed, rounds) = ReadAesKdf(dictionary, options);
                    return KdbxAes.TransformKey(composite, seed, rounds);
                }

                return KdbxArgon2.Derive(values, composite, options);
            }
            finally
            {
                if (values.TryGetValue("K", out var secret))
                    CryptographicOperations.ZeroMemory(secret.Data);
                if (values.TryGetValue("A", out var associatedData))
                    CryptographicOperations.ZeroMemory(associatedData.Data);
            }
        }

        private static byte[] TransformKey(
            ReadOnlySpan<byte> composite,
            byte[] dictionary,
            KdbxWriteOptions options)
        {
            if (options.Kdf == KdbxKdf.Aes)
            {
                return TransformKey(composite, dictionary, KdbxReadOptions.Default);
            }

            return KdbxArgon2.Derive(
                KdbxVariantDictionary.Read(dictionary, KdbxReadOptions.Default),
                composite,
                KdbxReadOptions.Default);
        }

        // TODO: Thoroughly review these legacy all-in-memory helpers and remove any dead paths.
        private static byte[] Decrypt(byte[] input, byte[] key, byte[] iv, byte[] cipherId)
        {
            if (cipherId.AsSpan().SequenceEqual(aesCipherUuid))
                return KdbxAes.DecryptCbc(input, key, iv);
            using var cipher = KdbxChaCha20.CreateOuter(key, iv);
            var result = input.ToArray();
            cipher.Transform(result);
            return result;
        }

        private static byte[] Encrypt(byte[] input, byte[] key, byte[] iv, KdbxOuterCipher cipher)
        {
            if (cipher == KdbxOuterCipher.Aes)
            {
                return KdbxAes.EncryptCbc(input, key, iv);
            }

            using var chacha = KdbxChaCha20.CreateOuter(key, iv);
            var result = input.ToArray();
            chacha.Transform(result);
            return result;
        }

        private static async Task WriteEncryptedPayloadAsync(
            KeePassDatabase database,
            byte[] innerKey,
            byte[] cipherKey,
            byte[] iv,
            KdbxWriteOptions options,
            Stream destination,
            CancellationToken cancellationToken)
        {
            if (options.Cipher == KdbxOuterCipher.Aes)
            {
                using var aes = Aes.Create();
                aes.Key = cipherKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using var encryptedStream = new CryptoStream(destination, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
                await WriteCompressedPayloadAsync(database, innerKey, options, encryptedStream, cancellationToken);
                encryptedStream.FlushFinalBlock();
                return;
            }

            using var chacha = KdbxChaCha20.CreateOuter(cipherKey, iv);
            using var chachaStream = new KdbxChaCha20WriteStream(destination, chacha);
            await WriteCompressedPayloadAsync(database, innerKey, options, chachaStream, cancellationToken);
        }

        private static async Task WriteCompressedPayloadAsync(
            KeePassDatabase database,
            byte[] innerKey,
            KdbxWriteOptions options,
            Stream destination,
            CancellationToken cancellationToken)
        {
            if (options.Compression == KdbxCompression.GZip)
            {
                using var compressed = new GZipStream(destination, CompressionLevel.SmallestSize, leaveOpen: true);
                await WritePayloadAsync(database, innerKey, compressed, cancellationToken);
                return;
            }

            await WritePayloadAsync(database, innerKey, destination, cancellationToken);
        }

        private static async Task WritePayloadAsync(KeePassDatabase database, byte[] innerKey, Stream stream, CancellationToken cancellationToken)
        {
            using var innerHeader = new KdbxInnerHeader(
                database.FormatState.InnerRandomStreamId,
                innerKey);
            foreach (var binary in database.BinaryPool.Records)
            {
                var data = new byte[binary.Length];
                Track(data);
                try
                {
                    binary.CopyTo(data);
                    innerHeader.BinaryPool.Add(data, binary.IsProtected);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(data);
                }
            }

            var innerHeaderBytes = innerHeader.Write();
            Track(innerHeaderBytes);
            try
            {
                await stream.WriteAsync(innerHeaderBytes, cancellationToken);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(innerHeaderBytes);
            }

            using var innerStream = KdbxInnerStream.Create(innerHeader.RandomStreamId, innerHeader.RandomStreamKey.Span);
            AdvanceInnerStream(innerStream, innerHeader.BinaryPool.Records);
            await using (var writer = KdbxXml.CreateWriter(stream))
            {
                await writer.WriteStartDocumentAsync();
                await writer.WriteStartElementAsync(null, "KeePassFile", null);
                await KdbxXmlMetaCodec.WriteAsync(writer, database.Meta, base64Timestamps: true, cancellationToken: cancellationToken);
                await KdbxXmlTreeCodec.WriteRootAsync(writer, database, innerStream, base64Timestamps: true, cancellationToken: cancellationToken);
                await writer.WriteEndElementAsync();
                await writer.WriteEndDocumentAsync();
                await writer.FlushAsync();
            }
        }

        private static async Task<KeePassDatabase> ParsePayloadAsync(
            Stream payload,
            KdbxOuterHeader header,
            KdbxReadOptions options,
            CancellationToken cancellationToken)
        {
            using var innerHeader = await KdbxInnerHeader.ReadAsync(
                payload,
                options,
                cancellationToken);
            var database = new KeePassDatabase();
            database.FormatState.InnerRandomStreamId = innerHeader.RandomStreamId;
            foreach (var binary in innerHeader.BinaryPool.Records)
            {
                var data = new byte[binary.Length];
                Track(data);
                try
                {
                    binary.CopyTo(data);
                    database.BinaryPool.Add(data, binary.IsProtected);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(data);
                }
            }

            using var reader = KdbxXml.CreateReader(payload, options);
            using var innerStream = KdbxInnerStream.Create(innerHeader.RandomStreamId, innerHeader.RandomStreamKey.Span);
            AdvanceInnerStream(innerStream, innerHeader.BinaryPool.Records);
            await KdbxXml.MoveToRootAsync(reader, "KeePassFile", cancellationToken);

            while (await reader.ReadAsync())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType != System.Xml.XmlNodeType.Element || reader.Depth != 1)
                {
                    continue;
                }

                if (reader.Name == "Meta")
                {
                    database.Meta = await KdbxXmlMetaCodec.ReadForDatabaseAsync(reader, database, innerStream, options, cancellationToken);
                }
                else if (reader.Name == "Root")
                {
                    await KdbxXmlTreeCodec.ReadRootAsync(reader, database, innerStream, options, cancellationToken);
                }
                else
                {
                    throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported KDBX XML document element.");
                }
            }

            KdbxXmlTreeCodec.ResolveAttachmentReferences(database);
            database.SourceWriteOptions = KdbxWriteOptions.From(header);
            return database;
        }

        private static void AdvanceInnerStream(IKdbxInnerStream innerStream, IReadOnlyList<KeePassBinaryRecord> binaries)
        {
            foreach (var binary in binaries)
            {
                if (!binary.IsProtected)
                {
                    continue;
                }

                var data = new byte[binary.Length];
                innerStream.Transform(data);
                CryptographicOperations.ZeroMemory(data);
            }
        }

        private static byte[] TransformKey(ReadOnlySpan<byte> composite, byte[] seed, ulong rounds)
        {
            return KdbxAes.TransformKey(composite, seed, rounds);
        }

        private static async Task WriteBlocksAsync(Stream stream, byte[] encrypted, byte[] baseKey, CancellationToken token)
        {
            ulong index = 0;
            for (var offset = 0; offset < encrypted.Length; index++)
            {
                var count = Math.Min(BlockSize, encrypted.Length - offset);
                await WriteBlockAsync(stream, index, encrypted.AsMemory(offset, count), baseKey, token);
                offset += count;
            }

            await WriteBlockAsync(stream, index, ReadOnlyMemory<byte>.Empty, baseKey, token);
        }

        private static async Task WriteBlockAsync(
            Stream stream,
            ulong index,
            ReadOnlyMemory<byte> block,
            byte[] baseKey,
            CancellationToken token)
        {
            var length = UInt32Bytes((uint)block.Length);
            Track(length);
            byte[]? key = null;
            byte[]? input = null;
            byte[]? tag = null;
            try
            {
                key = Sha512Concat(UInt64Bytes(index), baseKey);
                Track(key);
                input = BuildHmacInput(UInt64Bytes(index), length, block.Span);
                Track(input);
                tag = Hmac(key, input);
                Track(tag);
                await stream.WriteAsync(tag, token);
                await stream.WriteAsync(length, token);
                await stream.WriteAsync(block, token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(length);
                if (key is not null)
                    CryptographicOperations.ZeroMemory(key);
                if (input is not null)
                    CryptographicOperations.ZeroMemory(input);
                if (tag is not null)
                    CryptographicOperations.ZeroMemory(tag);
            }
        }

        private static byte[] ReadBlocks(
            ReadOnlySpan<byte> input,
            byte[] baseKey,
            KdbxReadOptions options)
        {
            using var result = new MemoryStream();
            var offset = 0;
            ulong index = 0;
            while (true)
            {
                if (offset > input.Length - 36)
                    throw new InvalidDataException("Truncated KDBX payload block.");
                var tag = input.Slice(offset, 32);
                offset += 32;
                var length = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(offset, 4));
                offset += 4;
                if (length > options.MaxBlockBytes)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX payload block exceeds the configured limit.");
                if (length > BlockSize || offset > input.Length - length)
                    throw new InvalidDataException("Invalid KDBX payload block length.");
                var block = input.Slice(offset, (int)length);
                offset += (int)length;
                byte[]? key = null;
                byte[]? hmacInput = null;
                byte[]? expected = null;
                try
                {
                    key = Sha512Concat(UInt64Bytes(index), baseKey);
                    Track(key);
                    hmacInput = BuildHmacInput(
                        UInt64Bytes(index),
                        UInt32Bytes(length),
                        block);
                    Track(hmacInput);
                    expected = Hmac(key, hmacInput);
                    Track(expected);
                    if (!CryptographicOperations.FixedTimeEquals(expected, tag))
                    {
                        throw new CryptographicException(
                            "KDBX payload HMAC validation failed.");
                    }

                    if (length == 0)
                    {
                        if (offset != input.Length)
                        {
                            throw new InvalidDataException(
                                "Trailing data follows the KDBX payload terminal block.");
                        }

                        return result.ToArray();
                    }

                    result.Write(block);
                    index++;
                }
                finally
                {
                    if (key is not null)
                        CryptographicOperations.ZeroMemory(key);
                    if (hmacInput is not null)
                        CryptographicOperations.ZeroMemory(hmacInput);
                    if (expected is not null)
                        CryptographicOperations.ZeroMemory(expected);
                }
            }
        }

        private static byte[] Compress(byte[] data)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, true))
                gzip.Write(data);
            return output.ToArray();
        }

        private static byte[] Decompress(byte[] data, uint compression, int maxOutputBytes)
        {
            if (compression == 0)
            {
                if (data.Length > maxOutputBytes)
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX payload exceeds the configured decompression limit.");
                return data;
            }

            if (compression != 1)
                throw new NotSupportedException("The KDBX compression algorithm is unsupported.");
            using var input = new GZipStream(new MemoryStream(data), CompressionMode.Decompress);
            using var output = new MemoryStream();
            var buffer = ArrayPool<byte>.Shared.Rent(81920);
            try
            {
                while (true)
                {
                    var read = input.Read(buffer, 0, buffer.Length);
                    if (read == 0)
                        break;
                    if (output.Length > maxOutputBytes - read)
                        throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The KDBX payload exceeds the configured decompression limit.");
                    output.Write(buffer, 0, read);
                }

                return output.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static async Task ReadExactlyAsync(Stream source, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                var read = await source.ReadAsync(buffer[offset..], cancellationToken);
                if (read == 0)
                {
                    throw new KdbxFormatException(KdbxFailureKind.Malformed, "Unexpected end of KDBX data.");
                }

                offset += read;
            }
        }

        private static void WriteField(Stream stream, byte id, ReadOnlySpan<byte> value)
        {
            stream.WriteByte(id);
            WriteInt32(stream, value.Length);
            stream.Write(value);
        }

        private static void WriteVariant(Stream stream, byte type, string name, byte[] value)
        {
            stream.WriteByte(type);
            var nameBytes = Encoding.UTF8.GetBytes(name);
            WriteInt32(stream, nameBytes.Length);
            stream.Write(nameBytes);
            WriteInt32(stream, value.Length);
            stream.Write(value);
        }

        private static byte ReadByte(ReadOnlySpan<byte> data, ref int offset)
        {
            if (offset >= data.Length)
                throw new InvalidDataException("Unexpected end of KDBX data.");
            return data[offset++];
        }

        private static ushort ReadUInt16(ReadOnlySpan<byte> data, ref int offset)
        {
            var value = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
            offset += 2;
            return value;
        }

        private static uint ReadUInt32(ReadOnlySpan<byte> data, ref int offset)
        {
            var value = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
            offset += 4;
            return value;
        }

        private static int ReadInt32(ReadOnlySpan<byte> data, ref int offset) => unchecked((int)ReadUInt32(data, ref offset));

        private static void WriteUInt16(Stream stream, ushort value)
        {
            Span<byte> buffer = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
            stream.Write(buffer);
        }

        private static void WriteUInt32(Stream stream, uint value)
        {
            Span<byte> buffer = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
            stream.Write(buffer);
        }

        private static void WriteInt32(Stream stream, int value) => WriteUInt32(stream, unchecked((uint)value));

        private static byte[] UInt32Bytes(uint value)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            return bytes;
        }

        private static byte[] UInt64Bytes(ulong value)
        {
            var bytes = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(bytes, value);
            return bytes;
        }

        private static byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

        private static byte[] Sha512(ReadOnlySpan<byte> data) => SHA512.HashData(data);

        private static byte[] Sha256Concat(params byte[][] values)
        {
            byte[]? intermediate = null;
            try
            {
                intermediate = Concat(values);
                Track(intermediate);
                return Sha256(intermediate);
            }
            finally
            {
                if (intermediate is not null)
                    CryptographicOperations.ZeroMemory(intermediate);
            }
        }

        private static byte[] Sha512Concat(params byte[][] values)
        {
            byte[]? intermediate = null;
            try
            {
                intermediate = Concat(values);
                Track(intermediate);
                return Sha512(intermediate);
            }
            finally
            {
                if (intermediate is not null)
                    CryptographicOperations.ZeroMemory(intermediate);
            }
        }

        private static byte[] Hmac(byte[] key, byte[] data) => HMACSHA256.HashData(key, data);

        private static void Track(byte[] buffer)
        {
            KdbxMemoryTestHooks.TrackSensitiveBuffer(buffer);
        }

        private static byte[] Concat(params byte[][] values)
        {
            var length = values.Sum(value => value.Length);
            var result = new byte[length];
            var offset = 0;
            foreach (var value in values)
            {
                value.CopyTo(result, offset);
                offset += value.Length;
            }

            return result;
        }

        /// <summary>
        /// Builds the HMAC input for one block as a single buffer, so the block
        /// bytes are copied once instead of through an intermediate array.
        /// </summary>
        private static byte[] BuildHmacInput(
            byte[] index,
            byte[] length,
            ReadOnlySpan<byte> block)
        {
            var result = new byte[index.Length + length.Length + block.Length];
            index.CopyTo(result, 0);
            length.CopyTo(result, index.Length);
            block.CopyTo(result.AsSpan(index.Length + length.Length));
            return result;
        }

        private sealed class KdbxChaCha20WriteStream : Stream
        {
            private const int TransformBufferBytes = 81920;
            private readonly Stream destination;
            private readonly KdbxChaCha20 cipher;
            private bool disposed;

            public KdbxChaCha20WriteStream(Stream destination, KdbxChaCha20 cipher)
            {
                this.destination = destination;
                this.cipher = cipher;
            }

            public override bool CanRead => false;

            public override bool CanSeek => false;

            public override bool CanWrite => !this.disposed;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
                this.destination.Flush();
            }

            public override Task FlushAsync(CancellationToken cancellationToken)
            {
                return this.destination.FlushAsync(cancellationToken);
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                this.Write(buffer.AsSpan(offset, count));
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                var transformed = ArrayPool<byte>.Shared.Rent(TransformBufferBytes);
                try
                {
                    while (!buffer.IsEmpty)
                    {
                        var count = Math.Min(buffer.Length, TransformBufferBytes);
                        buffer[..count].CopyTo(transformed);
                        this.cipher.Transform(transformed.AsSpan(0, count));
                        this.destination.Write(transformed, 0, count);
                        buffer = buffer[count..];
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(transformed);
                    ArrayPool<byte>.Shared.Return(transformed);
                }
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                return this.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                ObjectDisposedException.ThrowIf(this.disposed, this);
                var transformed = ArrayPool<byte>.Shared.Rent(TransformBufferBytes);
                try
                {
                    while (!buffer.IsEmpty)
                    {
                        var count = Math.Min(buffer.Length, TransformBufferBytes);
                        buffer[..count].CopyTo(transformed);
                        this.cipher.Transform(transformed.AsSpan(0, count));
                        await this.destination.WriteAsync(transformed.AsMemory(0, count), cancellationToken);
                        buffer = buffer[count..];
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(transformed);
                    ArrayPool<byte>.Shared.Return(transformed);
                }
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing && !this.disposed)
                {
                    this.disposed = true;
                }

                base.Dispose(disposing);
            }
        }

        private sealed class KdbxChaCha20ReadStream : Stream
        {
            private readonly Stream source;
            private readonly KdbxChaCha20 cipher;
            private bool disposed;

            public KdbxChaCha20ReadStream(Stream source, KdbxChaCha20 cipher)
            {
                this.source = source;
                this.cipher = cipher;
            }

            public override bool CanRead => !this.disposed;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                var read = this.source.Read(buffer, offset, count);
                this.cipher.Transform(buffer.AsSpan(offset, read));
                return read;
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                var read = await this.source.ReadAsync(buffer, cancellationToken);
                this.cipher.Transform(buffer.Span[..read]);
                return read;
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing && !this.disposed)
                {
                    this.cipher.Dispose();
                    this.disposed = true;
                }

                base.Dispose(disposing);
            }
        }

        private sealed class KdbxCountingReadStream : Stream
        {
            private readonly Stream source;
            private readonly int maxBytes;
            private readonly string limitMessage;
            private int count;

            public KdbxCountingReadStream(Stream source, int maxBytes, string? limitMessage = null)
            {
                this.source = source;
                this.maxBytes = maxBytes;
                this.limitMessage = limitMessage
                    ?? "The KDBX input exceeds the configured limit.";
            }

            public override bool CanRead => this.source.CanRead;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
            }

            [System.Diagnostics.CodeAnalysis.SuppressMessage("Microsoft.CodeQuality", "CA2012", Justification = "GetAwaiter consumes the returned ValueTask exactly once.")]
            public override int Read(byte[] buffer, int offset, int count)
            {
                return this.ReadAsync(buffer.AsMemory(offset, count)).GetAwaiter().GetResult();
            }

            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                var read = await this.source.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                {
                    return 0;
                }

                if ((long)this.count + read > this.maxBytes)
                {
                    throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, this.limitMessage);
                }

                this.count += read;
                return read;
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }
        }

        private sealed record Header(byte[] MasterSeed, byte[] Iv, byte[] KdfParameters, uint Compression, byte[] CipherId);
    }
}
