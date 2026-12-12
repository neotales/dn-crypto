using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// The incremental and seekable entry points: a writer, a reader, and the
    /// whole-file form that uses them.
    /// </summary>
    public static partial class AgeFile
    {
        /// <summary>
        /// Creates an incremental age encryption writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="recipients">The recipients that may decrypt the file.</param>
        /// <param name="armored">Whether to emit strict ASCII armor.</param>
        /// <returns>A write-only age stream.</returns>
        /// <remarks>
        /// The returned stream writes the age header immediately and writes the
        /// final authenticated chunk when it is completed or disposed.
        /// <example>
        /// <code lang="csharp">
        /// using var encrypted = AgeFile.CreateEncryptor(output, recipients);
        /// encrypted.Write(plaintext);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeEncryptionStream CreateEncryptor(
            Stream output,
            IReadOnlyList<AgeRecipient> recipients,
            bool armored = false)
        {
            ArgumentNullException.ThrowIfNull(output);
            if (!output.CanWrite)
            {
                throw new ArgumentException(
                    "The age output stream is not writable.",
                    nameof(output));
            }

            var header = PrepareHeader(recipients, out var fileKey);
            return new AgeEncryptionStream(output, header, fileKey, armored);
        }

        /// <summary>
        /// Creates an incremental age encryption writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="recipients">The recipients that may decrypt the file.</param>
        /// <param name="armored">Whether to emit strict ASCII armor.</param>
        /// <returns>A write-only age stream.</returns>
        public static AgeEncryptionStream CreateEncryptionStream(
            Stream output,
            IReadOnlyList<AgeRecipient> recipients,
            bool armored = false)
        {
            return CreateEncryptor(output, recipients, armored);
        }

        /// <summary>
        /// Creates an incremental age encryption writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="recipients">The recipients that may decrypt the file.</param>
        /// <param name="armored">Whether to emit strict ASCII armor.</param>
        /// <returns>A write-only age stream.</returns>
        public static AgeEncryptionStream EncryptWriter(
            Stream output,
            IReadOnlyList<AgeRecipient> recipients,
            bool armored = false)
        {
            return CreateEncryptor(output, recipients, armored);
        }

        /// <summary>
        /// Creates a reader that encrypts plaintext as it is read.
        /// </summary>
        /// <param name="input">The plaintext source stream.</param>
        /// <param name="recipients">The recipients that may decrypt the file.</param>
        /// <returns>A read-only stream containing the complete age file.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var encrypted = AgeFile.EncryptReader(plaintext, recipients);
        /// encrypted.CopyTo(output);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeEncryptionReader EncryptReader(
            Stream input,
            IReadOnlyList<AgeRecipient> recipients)
        {
            ArgumentNullException.ThrowIfNull(input);
            if (!input.CanRead)
            {
                throw new ArgumentException(
                    "The age plaintext stream is not readable.",
                    nameof(input));
            }

            var header = PrepareHeader(recipients, out var fileKey);
            return new AgeEncryptionReader(input, header, fileKey);
        }

        /// <summary>
        /// Creates a sequential age decryption reader.
        /// </summary>
        /// <param name="input">The encrypted input stream.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A read-only plaintext stream.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var reader = AgeFile.DecryptReader(input, identities);
        /// reader.CopyTo(output);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeDecryptionStream DecryptReader(
            Stream input,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(identities);
            if (identities.Count == 0)
            {
                throw new ArgumentException(
                    "At least one identity is required.",
                    nameof(identities));
            }

            var effectiveOptions = options ?? AgeReadOptions.Default;
            effectiveOptions.Validate();
            var binary = OpenBinaryInput(input, effectiveOptions);
            try
            {
                var header = ParseHeader(binary, effectiveOptions);
                RejectMixedScryptStanzas(header.Stanzas);
                var identityErrors = new List<Exception>();
                var fileKey = FindMatchingFileKey(
                    identities,
                    header.Stanzas,
                    identityErrors);
                if (fileKey is null)
                {
                    throw new AgeNoIdentityMatchException(
                        GetStanzaTypes(header.Stanzas),
                        identityErrors);
                }

                try
                {
                    VerifyHeaderMac(header.HeaderPrefix, header.Mac, fileKey);
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(fileKey);
                    throw;
                }

                return new AgeDecryptionStream(
                    binary,
                    ownsInput: true,
                    fileKey,
                    effectiveOptions);
            }
            catch
            {
                binary.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Creates a sequential age decryption reader.
        /// </summary>
        /// <param name="input">The encrypted input stream.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A read-only plaintext stream.</returns>
        public static AgeDecryptionStream CreateDecryptReader(
            Stream input,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            return DecryptReader(input, identities, options);
        }

        /// <summary>
        /// Creates a sequential age decryption reader.
        /// </summary>
        /// <param name="input">The encrypted input stream.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A read-only plaintext stream.</returns>
        public static AgeDecryptionStream CreateDecryptor(
            Stream input,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            return DecryptReader(input, identities, options);
        }

        /// <summary>
        /// Creates an incremental age encryption writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="recipients">The recipients that may decrypt the file.</param>
        /// <param name="armored">Whether to emit strict ASCII armor.</param>
        /// <returns>A write-only age stream.</returns>
        public static AgeEncryptionStream CreateWriteStream(
            Stream output,
            IReadOnlyList<AgeRecipient> recipients,
            bool armored = false)
        {
            return CreateEncryptor(output, recipients, armored);
        }

        /// <summary>
        /// Creates a seekable random-access age decryption reader.
        /// </summary>
        /// <param name="input">A seekable encrypted input stream.</param>
        /// <param name="encryptedSize">The encrypted file size, including its header.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A seekable plaintext reader and its plaintext length.</returns>
        /// <remarks>
        /// The source position is restored before this method returns. The final
        /// chunk is authenticated before the reader is returned.
        /// <example>
        /// <code lang="csharp">
        /// var reader = AgeFile.DecryptReaderAt(input, encrypted.Length, identities);
        /// var archive = new ZipArchive(reader, ZipArchiveMode.Read);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeDecryptionReaderAt DecryptReaderAt(
            Stream input,
            long encryptedSize,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(identities);
            if (identities.Count == 0)
            {
                throw new ArgumentException(
                    "At least one identity is required.",
                    nameof(identities));
            }

            if (!input.CanRead || !input.CanSeek)
            {
                throw new ArgumentException(
                    "The age input stream must be readable and seekable.",
                    nameof(input));
            }

            ArgumentOutOfRangeException.ThrowIfNegative(encryptedSize);

            var effectiveOptions = options ?? AgeReadOptions.Default;
            effectiveOptions.Validate();
            var originalPosition = input.Position;
            try
            {
                input.Position = 0;
                var probe = new byte[AgeArmor.DetectionPrefixLength];
                var probeLength = ReadProbe(input, probe, encryptedSize);
                if (AgeArmor.StartsWithBeginMarker(probe.AsSpan(0, probeLength)))
                {
                    throw new AgeException(
                        "Random-access decryption does not support armored input.");
                }

                input.Position = 0;
                using var bounded = new BoundedReadStream(input, encryptedSize);
                var header = ParseHeader(bounded, effectiveOptions);
                RejectMixedScryptStanzas(header.Stanzas);
                var identityErrors = new List<Exception>();
                var fileKey = FindMatchingFileKey(
                    identities,
                    header.Stanzas,
                    identityErrors);
                if (fileKey is null)
                {
                    throw new AgeNoIdentityMatchException(
                        GetStanzaTypes(header.Stanzas),
                        identityErrors);
                }

                try
                {
                    VerifyHeaderMac(header.HeaderPrefix, header.Mac, fileKey);
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(fileKey);
                    throw;
                }

                var payloadOffset = checked(bounded.Position + AgeStreamCipher.NonceSize);
                if (payloadOffset > encryptedSize)
                {
                    CryptographicOperations.ZeroMemory(fileKey);
                    throw new AgeException("The age payload is truncated.");
                }

                var payloadSize = encryptedSize - payloadOffset;
                return new AgeDecryptionReaderAt(
                    input,
                    payloadOffset,
                    payloadSize,
                    fileKey,
                    effectiveOptions);
            }
            finally
            {
                input.Position = originalPosition;
            }
        }

        /// <summary>
        /// Creates a seekable random-access age decryption reader.
        /// </summary>
        /// <param name="input">A seekable encrypted input stream.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A seekable plaintext reader.</returns>
        public static AgeDecryptionReaderAt CreateReaderAt(
            Stream input,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            return DecryptReaderAt(input, input.Length, identities, options);
        }

        /// <summary>
        /// Creates a seekable random-access age decryption reader.
        /// </summary>
        /// <param name="input">A seekable encrypted input stream.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A seekable plaintext reader.</returns>
        public static AgeDecryptionReaderAt DecryptReaderAt(
            Stream input,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            return DecryptReaderAt(input, input.Length, identities, options);
        }

        /// <summary>
        /// Opens a seekable random-access age decryption reader.
        /// </summary>
        /// <param name="input">A seekable encrypted input stream.</param>
        /// <param name="encryptedSize">The encrypted file size, including its header.</param>
        /// <param name="identities">The identities that may decrypt the file.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>The plaintext reader and its length.</returns>
        public static (Stream reader, long length) OpenDecryptReaderAt(
            Stream input,
            long encryptedSize,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            var reader = DecryptReaderAt(
                input,
                encryptedSize,
                identities,
                options);
            return (reader, reader.Length);
        }

        /// <summary>
        /// Extracts a detached binary age header.
        /// </summary>
        /// <param name="input">The age input stream.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>The canonical serialized header.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var header = AgeFile.ExtractHeader(input);
        /// var fileKey = AgeFile.DecryptHeader(header, identities);
        /// </code>
        /// </example>
        /// </remarks>
        public static byte[] ExtractHeader(
            Stream input,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            var effectiveOptions = options ?? AgeReadOptions.Default;
            effectiveOptions.Validate();
            using var binary = OpenBinaryInput(input, effectiveOptions);
            var header = ParseHeader(binary, effectiveOptions);
            return Encoding.ASCII.GetBytes(header.Header);
        }

        /// <summary>
        /// Decrypts a detached age header and returns its file key.
        /// </summary>
        /// <param name="header">The detached binary header.</param>
        /// <param name="identities">The identities that may decrypt the header.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>The decrypted file key.</returns>
        /// <remarks>
        /// The returned file key can be supplied to
        /// <see cref="AgeIdentity.FromFileKey(ReadOnlySpan{byte})"/> when the
        /// detached header and payload are processed separately.
        /// <example>
        /// <code lang="csharp">
        /// var fileKey = AgeFile.DecryptHeader(header, identities);
        /// var identity = AgeIdentity.FromFileKey(fileKey);
        /// </code>
        /// </example>
        /// </remarks>
        public static byte[] DecryptHeader(
            ReadOnlySpan<byte> header,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(identities);
            if (identities.Count == 0)
            {
                throw new ArgumentException(
                    "At least one identity is required.",
                    nameof(identities));
            }

            var effectiveOptions = options ?? AgeReadOptions.Default;
            effectiveOptions.Validate();
            using var input = new MemoryStream(header.ToArray(), writable: false);
            var parsed = ParseHeader(input, effectiveOptions);
            RejectMixedScryptStanzas(parsed.Stanzas);
            var identityErrors = new List<Exception>();
            var fileKey = FindMatchingFileKey(
                identities,
                parsed.Stanzas,
                identityErrors);
            if (fileKey is null)
            {
                throw new AgeNoIdentityMatchException(
                    GetStanzaTypes(parsed.Stanzas),
                    identityErrors);
            }

            try
            {
                VerifyHeaderMac(parsed.HeaderPrefix, parsed.Mac, fileKey);
                return fileKey;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(fileKey);
                throw;
            }
        }

        /// <summary>
        /// Decrypts a detached age header from a stream and returns its file key.
        /// </summary>
        /// <param name="header">The detached binary header stream.</param>
        /// <param name="identities">The identities that may decrypt the header.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>The decrypted file key.</returns>
        public static byte[] DecryptHeader(
            Stream header,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(header);
            ArgumentNullException.ThrowIfNull(identities);
            if (identities.Count == 0)
            {
                throw new ArgumentException(
                    "At least one identity is required.",
                    nameof(identities));
            }

            var effectiveOptions = options ?? AgeReadOptions.Default;
            effectiveOptions.Validate();
            var parsed = ParseHeader(header, effectiveOptions);
            RejectMixedScryptStanzas(parsed.Stanzas);
            var identityErrors = new List<Exception>();
            var fileKey = FindMatchingFileKey(
                identities,
                parsed.Stanzas,
                identityErrors);
            if (fileKey is null)
            {
                throw new AgeNoIdentityMatchException(
                    GetStanzaTypes(parsed.Stanzas),
                    identityErrors);
            }

            try
            {
                VerifyHeaderMac(parsed.HeaderPrefix, parsed.Mac, fileKey);
                return fileKey;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(fileKey);
                throw;
            }
        }

        /// <summary>
        /// Creates an identity that uses a file key obtained from a detached header.
        /// </summary>
        /// <param name="fileKey">The 16-byte age file key.</param>
        /// <returns>An identity that returns the supplied file key.</returns>
        public static AgeIdentity NewInjectedFileKeyIdentity(ReadOnlySpan<byte> fileKey)
        {
            return AgeIdentity.FromFileKey(fileKey);
        }

        private static string PrepareHeader(
            IReadOnlyList<AgeRecipient> recipients,
            out byte[] fileKey)
        {
            ArgumentNullException.ThrowIfNull(recipients);
            if (recipients.Count == 0)
            {
                throw new ArgumentException(
                    "At least one recipient is required.",
                    nameof(recipients));
            }

            if (recipients.Count > AgeReadOptions.Default.MaxStanzas)
            {
                throw new ArgumentException(
                    "The age header has too many recipient stanzas.",
                    nameof(recipients));
            }

            var scryptRecipients = 0;
            for (var index = 0; index < recipients.Count; index++)
            {
                ArgumentNullException.ThrowIfNull(recipients[index]);
                if (string.Equals(
                    recipients[index].Kind,
                    ScryptAge.Type,
                    StringComparison.Ordinal))
                {
                    scryptRecipients++;
                }
            }

            if (scryptRecipients > 0 && recipients.Count != 1)
            {
                throw new ArgumentException(
                    "A passphrase recipient must be the only recipient.",
                    nameof(recipients));
            }

            fileKey = RandomNumberGenerator.GetBytes(16);
            try
            {
                var stanzas = new List<Stanza>();
                string[]? expectedLabels = null;
                for (var index = 0; index < recipients.Count; index++)
                {
                    IReadOnlyList<string> labels;
                    IReadOnlyList<Stanza> recipientStanzas;
                    if (recipients[index] is IAgeRecipientWithLabels labeledRecipient)
                    {
                        recipientStanzas = labeledRecipient.WrapWithLabels(
                            fileKey,
                            out labels);
                    }
                    else
                    {
                        recipientStanzas = recipients[index].Wrap(fileKey);
                        labels = recipients[index].Labels;
                    }

                    if (recipientStanzas is null || recipientStanzas.Count == 0)
                    {
                        throw new ArgumentException(
                            "An age recipient must return at least one stanza.",
                            nameof(recipients));
                    }

                    var normalizedLabels = NormalizeLabels(labels);
                    if (expectedLabels is null)
                    {
                        expectedLabels = normalizedLabels;
                    }
                    else if (!expectedLabels.SequenceEqual(
                        normalizedLabels,
                        StringComparer.Ordinal))
                    {
                        throw new ArgumentException(
                            "Recipients with different encryption labels cannot be mixed.",
                            nameof(recipients));
                    }

                    if (recipientStanzas.Count >
                        AgeReadOptions.Default.MaxStanzas - stanzas.Count)
                    {
                        throw new ArgumentException(
                            "The age header has too many recipient stanzas.",
                            nameof(recipients));
                    }

                    foreach (var stanza in recipientStanzas)
                    {
                        if (stanza is null)
                        {
                            throw new ArgumentException(
                                "An age recipient returned a null stanza.",
                                nameof(recipients));
                        }

                        stanzas.Add(stanza);
                    }
                }

                return BuildHeader(stanzas, fileKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(fileKey);
                fileKey = [];
                throw;
            }
        }

        private static int ReadProbe(Stream input, byte[] buffer, long limit)
        {
            var count = Math.Min(buffer.Length, (int)Math.Min(limit, buffer.Length));
            var offset = 0;
            while (offset < count)
            {
                var read = input.Read(buffer, offset, count - offset);
                if (read == 0)
                {
                    break;
                }

                offset += read;
            }

            return offset;
        }

        private sealed class BoundedReadStream : Stream
        {
            private readonly Stream inner;
            private readonly long length;
            private long position;

            internal BoundedReadStream(Stream inner, long length)
            {
                this.inner = inner;
                this.length = length;
            }

            public override long Position
            {
                get => this.position;
                set => throw new NotSupportedException();
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                var remaining = this.length - this.position;
                if (remaining <= 0)
                {
                    return 0;
                }

                var read = this.inner.Read(
                    buffer,
                    offset,
                    (int)Math.Min(count, remaining));
                this.position += read;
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
    }
}
