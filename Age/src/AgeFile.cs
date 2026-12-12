using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Encrypts and decrypts age v1 files.
    /// </summary>
    /// <remarks>
    /// <code lang="csharp">
    /// var key = AgeKey.Create();
    /// using var plain = new MemoryStream("hello"u8.ToArray());
    /// using var encrypted = new MemoryStream();
    /// AgeFile.Encrypt(plain, encrypted, [AgeRecipient.FromPublicKey(key.PublicKey)]);
    /// </code>
    /// </remarks>
    public static partial class AgeFile
    {
        private const int ChunkSize = 64 * 1024;

        /// <summary>
        /// Encrypts a file with the supplied recipients.
        /// </summary>
        /// <param name="inputPath">The plaintext file to read.</param>
        /// <param name="outputPath">The age file to write.</param>
        /// <param name="recipients">The recipients the file is encrypted to.</param>
        /// <exception cref="ArgumentException">No recipient was supplied, or the recipients conflict.</exception>
        /// <exception cref="ArgumentOutOfRangeException">A recipient exceeded the header bounds.</exception>
        public static void EncryptFile(string inputPath, string outputPath, IReadOnlyList<AgeRecipient> recipients)
        {
            using var input = File.OpenRead(inputPath);
            using var output = File.Create(outputPath);
            Encrypt(input, output, recipients);
        }

        /// <summary>
        /// Decrypts a file with the supplied identities.
        /// </summary>
        /// <param name="inputPath">The age file to read.</param>
        /// <param name="outputPath">The plaintext file to write.</param>
        /// <param name="identities">The identities to try.</param>
        /// <exception cref="ArgumentException">No identity was supplied.</exception>
        /// <exception cref="AgeNoIdentityMatchException">No identity matched a recipient stanza.</exception>
        /// <exception cref="AgeException">The file is malformed, or authentication failed.</exception>
        public static void DecryptFile(string inputPath, string outputPath, IReadOnlyList<AgeIdentity> identities)
        {
            using var input = File.OpenRead(inputPath);
            using var output = File.Create(outputPath);
            Decrypt(input, output, identities);
        }

        /// <summary>
        /// Encrypts plaintext from a stream into an age v1 stream.
        /// </summary>
        /// <param name="input">The plaintext stream, which is read to its end.</param>
        /// <param name="output">The stream the age file is written to.</param>
        /// <param name="recipients">The recipients the stream is encrypted to.</param>
        /// <param name="armored">
        /// Whether to write the ASCII-armored form rather than the binary one.
        /// </param>
        /// <exception cref="ArgumentNullException">A stream or the recipient list is null.</exception>
        /// <exception cref="ArgumentException">
        /// The plaintext stream is not readable, no recipient was supplied, or the
        /// recipients conflict.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException">A recipient exceeded the header bounds.</exception>
        public static void Encrypt(
            Stream input,
            Stream output,
            IReadOnlyList<AgeRecipient> recipients,
            bool armored = false)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            if (!input.CanRead)
            {
                throw new ArgumentException(
                    "The age plaintext stream is not readable.",
                    nameof(input));
            }

            using var encryptor = CreateEncryptor(output, recipients, armored);
            var buffer = new byte[AgeStreamCipher.ChunkSize];
            try
            {
                while (true)
                {
                    var read = input.Read(buffer, 0, buffer.Length);
                    if (read == 0)
                    {
                        break;
                    }

                    encryptor.Write(buffer.AsSpan(0, read));
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }

            encryptor.Complete();
        }

        /// <summary>
        /// Decrypts an age v1 stream into plaintext. The binary and the ASCII-armored
        /// forms are both accepted, and the form is detected from the input.
        /// </summary>
        /// <param name="input">The age file stream.</param>
        /// <param name="output">The stream the plaintext is written to.</param>
        /// <param name="identities">The identities to try, in order.</param>
        /// <param name="options">The bounds applied while parsing, or the defaults.</param>
        /// <exception cref="ArgumentNullException">A stream or the identity list is null.</exception>
        /// <exception cref="ArgumentException">No identity was supplied.</exception>
        /// <exception cref="ArgumentOutOfRangeException">A bound in <paramref name="options"/> is below its minimum.</exception>
        /// <exception cref="AgeNoIdentityMatchException">No identity matched a recipient stanza.</exception>
        /// <exception cref="AgeException">The file is malformed, or authentication failed.</exception>
        public static void Decrypt(
            Stream input,
            Stream output,
            IReadOnlyList<AgeIdentity> identities,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentNullException.ThrowIfNull(identities);
            if (identities.Count == 0)
                throw new ArgumentException("At least one identity is required.", nameof(identities));

            options ??= AgeReadOptions.Default;
            options.Validate();

            byte[]? fileKey = null;
            Stream? binary = null;
            try
            {
                binary = OpenBinaryInput(input, options);
                var header = ParseHeader(binary, options);
                RejectMixedScryptStanzas(header.Stanzas);
                var identityErrors = new List<Exception>();
                fileKey = FindMatchingFileKey(
                    identities,
                    header.Stanzas,
                    identityErrors);
                if (fileKey is null)
                {
                    throw new AgeNoIdentityMatchException(
                        GetStanzaTypes(header.Stanzas),
                        identityErrors);
                }

                VerifyHeaderMac(header.HeaderPrefix, header.Mac, fileKey);
                DecryptPayload(binary, output, fileKey, options);
            }
            finally
            {
                if (fileKey is not null)
                    CryptographicOperations.ZeroMemory(fileKey);

                binary?.Dispose();
            }
        }

        private static string[] NormalizeLabels(IReadOnlyList<string>? labels)
        {
            if (labels is null || labels.Count == 0)
                return [];

            var normalized = labels.ToArray();
            for (var i = 0; i < normalized.Length; i++)
            {
                if (normalized[i] is null)
                {
                    throw new ArgumentException(
                        "An age recipient returned a null label.",
                        nameof(labels));
                }
            }

            Array.Sort(normalized, StringComparer.Ordinal);
            return normalized;
        }

        private static void RejectMixedScryptStanzas(IReadOnlyList<Stanza> stanzas)
        {
            var scrypt = 0;
            for (var i = 0; i < stanzas.Count; i++)
            {
                if (string.Equals(stanzas[i].Type, ScryptAge.Type, StringComparison.Ordinal))
                    scrypt++;
            }

            if (scrypt > 0 && stanzas.Count != 1)
            {
                throw new AgeException(
                    "A passphrase-encrypted file must have a single scrypt recipient.");
            }
        }

        private static Stream OpenBinaryInput(Stream input, AgeReadOptions options)
        {
            var probe = new byte[AgeArmor.DetectionPrefixLength];
            var read = 0;
            while (read < probe.Length)
            {
                var n = input.Read(probe, read, probe.Length - read);
                if (n == 0)
                    break;

                read += n;
            }

            if (AgeArmor.StartsWithBeginMarker(probe.AsSpan(0, read)))
            {
                var prefixed = new PrefixedStream(probe, read, input);
                return AgeArmor.CreateReader(prefixed, options);
            }

            return new PrefixedStream(probe, read, input);
        }

        private static byte[]? FindMatchingFileKey(
            IReadOnlyList<AgeIdentity> identities,
            IReadOnlyList<Stanza> stanzas,
            List<Exception> identityErrors)
        {
            var orderedIdentities = OrderIdentities(identities);
            for (var i = 0; i < orderedIdentities.Count; i++)
            {
                try
                {
                    var fileKey = orderedIdentities[i].Unwrap(stanzas);
                    if (fileKey is not null)
                        return fileKey;

                    identityErrors.Add(
                        new AgeIdentityMismatchException(orderedIdentities[i].Kind));
                }
                catch (AgeIdentityMismatchException exception)
                {
                    identityErrors.Add(exception);
                }
                catch (AgePluginNoMatchException exception)
                {
                    identityErrors.Add(exception);
                }
            }

            return null;
        }

        private static List<AgeIdentity> OrderIdentities(
            IReadOnlyList<AgeIdentity> identities)
        {
            var native = new List<AgeIdentity>();
            var extensions = new List<AgeIdentity>();
            for (var i = 0; i < identities.Count; i++)
            {
                ArgumentNullException.ThrowIfNull(identities[i]);
                if (IsNativeIdentity(identities[i]))
                    native.Add(identities[i]);
                else
                    extensions.Add(identities[i]);
            }

            native.AddRange(extensions);
            return native;
        }

        private static bool IsNativeIdentity(AgeIdentity identity)
        {
            return identity is X25519AgeIdentity
                or MlKem768X25519AgeIdentity
                or ScryptAgeIdentity;
        }

        private static string[] GetStanzaTypes(IReadOnlyList<Stanza> stanzas)
        {
            var stanzaTypes = new string[stanzas.Count];
            for (var i = 0; i < stanzas.Count; i++)
                stanzaTypes[i] = stanzas[i].Type;

            return stanzaTypes;
        }

        private static string BuildHeader(IReadOnlyList<Stanza> stanzas, byte[] fileKey)
        {
            var builder = new StringBuilder();
            builder.Append("age-encryption.org/v1\n");
            foreach (var stanza in stanzas)
            {
                ValidateStanza(stanza);
                builder.Append("-> ").Append(stanza.Type);
                for (var i = 0; i < stanza.Args.Length; i++)
                    builder.Append(' ').Append(stanza.Args[i]);

                builder.Append('\n');
                AppendWrappedBase64(builder, stanza.Body);
            }

            builder.Append("---");
            var prefix = builder.ToString();
            var mac = ComputeHeaderMac(prefix, fileKey);
            var header = prefix + " " + AgeBase64.Encode(mac) + "\n";
            if (Encoding.ASCII.GetByteCount(header) > AgeReadOptions.Default.MaxHeaderBytes)
                throw new ArgumentException("The age header is too large.", nameof(stanzas));

            return header;
        }

        private static void ValidateStanza(Stanza stanza)
        {
            if (!IsValidHeaderString(stanza.Type))
            {
                throw new ArgumentException(
                    "The age recipient stanza type is invalid.",
                    nameof(stanza));
            }

            for (var i = 0; i < stanza.Args.Length; i++)
            {
                if (!IsValidHeaderString(stanza.Args[i]))
                {
                    throw new ArgumentException(
                        "The age recipient stanza argument is invalid.",
                        nameof(stanza));
                }
            }

            if (stanza.Args.Length > AgeReadOptions.Default.MaxStanzaArguments)
            {
                throw new ArgumentException(
                    "The age recipient stanza has too many arguments.",
                    nameof(stanza));
            }

            if (stanza.Body.Length > AgeReadOptions.Default.MaxStanzaBodyBytes)
            {
                throw new ArgumentException(
                    "The age recipient stanza body is too large.",
                    nameof(stanza));
            }
        }

        private static bool IsValidHeaderString(string value)
        {
            if (value.Length == 0)
                return false;

            for (var i = 0; i < value.Length; i++)
            {
                if (value[i] < 33 || value[i] > 126)
                    return false;
            }

            return true;
        }

        private static void AppendWrappedBase64(StringBuilder builder, byte[] body)
        {
            var encoded = AgeBase64.Encode(body);
            for (var offset = 0; offset < encoded.Length; offset += 64)
                builder.Append(encoded.AsSpan(offset, Math.Min(64, encoded.Length - offset))).Append('\n');

            if (encoded.Length % 64 == 0)
                builder.Append('\n');
        }

        private static byte[] ComputeHeaderMac(string headerPrefix, byte[] fileKey)
        {
            var key = CryptoPrimitives.Hkdf(fileKey, [], "header");
            try
            {
                using var hmac = new HMACSHA256(key);
                return hmac.ComputeHash(Encoding.ASCII.GetBytes(headerPrefix));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private static void VerifyHeaderMac(string headerPrefix, byte[] mac, byte[] fileKey)
        {
            var expected = ComputeHeaderMac(headerPrefix, fileKey);
            if (!CryptographicOperations.FixedTimeEquals(expected, mac))
                throw new AgeException("The age header MAC is invalid.");
        }

        private static void DecryptPayload(Stream input, Stream output, byte[] fileKey, AgeReadOptions options)
        {
            var nonce = new byte[16];
            ReadExactly(input, nonce);
            var payloadKey = CryptoPrimitives.Hkdf(fileKey, nonce, "payload");
            var encryptedChunk = new byte[ChunkSize + 16];
            var plaintext = new byte[ChunkSize];
            var chunkNonce = new byte[12];
            try
            {
                using var aead = new ChaCha20Poly1305(payloadKey);
                ulong counter = 0;
                long totalPlaintext = 0;

                while (true)
                {
                    var read = ReadAtMost(input, encryptedChunk, encryptedChunk.Length);
                    if (read == 0)
                        throw new AgeException("The age payload ended before the final chunk.");

                    if (read < 16)
                        throw new AgeException("The age payload chunk is truncated.");

                    var plaintextLength = read - 16;
                    if (plaintextLength == 0 && counter != 0)
                        throw new AgeException("The age payload contains an empty non-final chunk.");

                    var isFinal = read < encryptedChunk.Length;
                    totalPlaintext += plaintextLength;
                    if (totalPlaintext > options.MaxPayloadBytes)
                        throw new AgeException("The age payload exceeds the configured limit.");

                    for (var attempt = 0; attempt < 2; attempt++)
                    {
                        BuildChunkNonce(counter, isFinal, chunkNonce);
                        try
                        {
                            aead.Decrypt(
                                chunkNonce,
                                encryptedChunk.AsSpan(0, plaintextLength),
                                encryptedChunk.AsSpan(plaintextLength, 16),
                                plaintext.AsSpan(0, plaintextLength));
                            break;
                        }
                        catch (CryptographicException) when (!isFinal && attempt == 0)
                        {
                            isFinal = true;
                        }
                        catch (CryptographicException ex)
                        {
                            throw new AgeException("The age payload authentication failed.", ex);
                        }
                    }

                    if (isFinal)
                    {
                        if (input.ReadByte() >= 0)
                            throw new AgeException("The age payload has trailing data.");

                        output.Write(plaintext, 0, plaintextLength);
                        return;
                    }

                    output.Write(plaintext, 0, plaintextLength);
                    counter++;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadKey);
                CryptographicOperations.ZeroMemory(encryptedChunk);
                CryptographicOperations.ZeroMemory(plaintext);
                CryptographicOperations.ZeroMemory(chunkNonce);
                CryptographicOperations.ZeroMemory(nonce);
            }
        }

        private static void BuildChunkNonce(ulong counter, bool isFinal, Span<byte> nonce)
        {
            for (var i = 10; i >= 0; i--)
            {
                nonce[i] = (byte)counter;
                counter >>= 8;
            }

            nonce[11] = isFinal ? (byte)1 : (byte)0;
        }

        private static int ReadAtMost(Stream input, byte[] buffer, int count)
        {
            var offset = 0;
            while (offset < count)
            {
                var read = input.Read(buffer.AsSpan(offset, count - offset));
                if (read == 0)
                    break;

                offset += read;
            }

            return offset;
        }

        private static void ReadExactly(Stream input, byte[] buffer)
        {
            if (ReadAtMost(input, buffer, buffer.Length) != buffer.Length)
                throw new AgeException("The age file is truncated.");
        }

        private static ParsedHeader ParseHeader(Stream input, AgeReadOptions options)
        {
            var prefix = new StringBuilder();
            var version = ReadAsciiLine(input, options.MaxHeaderBytes) ??
                throw new AgeException("The age header is empty.");
            if (!string.Equals(version, "age-encryption.org/v1", StringComparison.Ordinal))
                throw new AgeException("The age file version is unsupported.");

            prefix.Append(version).Append('\n');
            EnsureHeaderBudget(prefix.Length, options);
            var stanzas = new List<Stanza>();
            while (true)
            {
                var line = ReadAsciiLine(input, options.MaxHeaderBytes) ??
                    throw new AgeException("The age header is truncated.");
                if (line.StartsWith("---", StringComparison.Ordinal))
                {
                    var headerBytes = (long)prefix.Length + line.Length + 1;
                    EnsureHeaderBudget(headerBytes, options);
                    var mac = ParseFooter(line);
                    if (stanzas.Count == 0)
                        throw new AgeException("The age header has no recipient stanzas.");

                    prefix.Append("---");
                    var headerPrefix = prefix.ToString();
                    var header = headerPrefix + " " + AgeBase64.Encode(mac) + "\n";
                    return new ParsedHeader(stanzas, headerPrefix, mac, header);
                }

                if (!line.StartsWith("-> ", StringComparison.Ordinal))
                    throw new AgeException("The age recipient stanza is invalid.");

                if (stanzas.Count >= options.MaxStanzas)
                    throw new AgeException("The age header has too many recipient stanzas.");

                prefix.Append(line).Append('\n');
                EnsureHeaderBudget(prefix.Length, options);
                var args = ParseStanzaArguments(line, options.MaxStanzaArguments);
                using var body = new MemoryStream();
                while (true)
                {
                    var bodyLine = ReadAsciiLine(input, options.MaxHeaderBytes) ??
                        throw new AgeException("The age recipient body is truncated.");
                    prefix.Append(bodyLine).Append('\n');
                    EnsureHeaderBudget(prefix.Length, options);
                    var bodyBytes = DecodeBodyLine(bodyLine);
                    if (bodyBytes.Length > 48)
                        throw new AgeException("The age recipient body line is too large.");

                    body.Write(bodyBytes);
                    if (body.Length > options.MaxStanzaBodyBytes)
                        throw new AgeException("The age recipient stanza body is too large.");

                    if (bodyBytes.Length < 48)
                        break;
                }

                stanzas.Add(new Stanza(args[0], args[1..], body.ToArray()));
            }
        }

        private static string[] ParseStanzaArguments(string line, int maxArguments)
        {
            var arguments = line[3..].Split(' ', StringSplitOptions.None);
            if (arguments.Length == 0 || arguments.Length - 1 > maxArguments)
                throw new AgeException("The age recipient stanza has too many arguments.");

            for (var i = 0; i < arguments.Length; i++)
            {
                if (!IsValidHeaderString(arguments[i]))
                    throw new AgeException("The age recipient stanza argument is invalid.");
            }

            return arguments;
        }

        private static byte[] ParseFooter(string line)
        {
            if (!line.StartsWith("--- ", StringComparison.Ordinal) || line.Length == 4)
                throw new AgeException("The age header closing line is invalid.");

            var encodedMac = line[4..];
            if (!IsValidHeaderString(encodedMac))
                throw new AgeException("The age header closing line is invalid.");

            byte[] mac;
            try
            {
                mac = AgeBase64.Decode(encodedMac);
            }
            catch (FormatException exception)
            {
                throw new AgeException("The age header closing line is invalid.", exception);
            }

            if (mac.Length != 32)
                throw new AgeException("The age header closing line is invalid.");

            return mac;
        }

        private static byte[] DecodeBodyLine(string line)
        {
            try
            {
                return AgeBase64.Decode(line);
            }
            catch (FormatException exception)
            {
                throw new AgeException("The age recipient body is invalid.", exception);
            }
        }

        private static void EnsureHeaderBudget(long headerBytes, AgeReadOptions options)
        {
            if (headerBytes > options.MaxHeaderBytes)
                throw new AgeException("The age header is too large.");
        }

        private static string? ReadAsciiLine(Stream input, int maxLength)
        {
            var buffer = new byte[Math.Min(256, maxLength)];
            var length = 0;
            while (true)
            {
                var value = input.ReadByte();
                if (value < 0)
                    return length == 0 ? null : throw new AgeException("The age header line is truncated.");

                if (value == '\n')
                    return Encoding.ASCII.GetString(buffer, 0, length);

                if (value > 0x7f)
                    throw new AgeException("The age header contains non-ASCII characters.");

                if (value == '\r')
                    throw new AgeException("The age header must use LF line endings.");

                if (length >= maxLength)
                    throw new AgeException("The age header line is too large.");

                if (length == buffer.Length)
                    buffer = GrowLineBuffer(buffer, maxLength);

                buffer[length++] = (byte)value;
            }
        }

        private static byte[] GrowLineBuffer(byte[] buffer, int maxLength)
        {
            var nextLength = buffer.Length > maxLength / 2
                ? maxLength
                : Math.Min(maxLength, buffer.Length * 2);
            var next = new byte[nextLength];
            buffer.AsSpan().CopyTo(next);
            return next;
        }

        private sealed record ParsedHeader
        {
            public ParsedHeader(
                IReadOnlyList<Stanza> stanzas,
                string headerPrefix,
                byte[] mac,
                string header)
            {
                this.Stanzas = stanzas;
                this.HeaderPrefix = headerPrefix;
                this.Mac = mac;
                this.Header = header;
            }

            public IReadOnlyList<Stanza> Stanzas
            {
                get;
            }

            public string HeaderPrefix
            {
                get;
            }

            public byte[] Mac
            {
                get;
            }

            public string Header
            {
                get;
            }
        }

        private sealed class PrefixedStream : Stream
        {
            private readonly byte[] prefix;
            private readonly Stream inner;
            private readonly int prefixLength;
            private int prefixOffset;

            public PrefixedStream(byte[] prefix, int prefixLength, Stream inner)
            {
                this.prefix = prefix;
                this.prefixLength = prefixLength;
                this.inner = inner;
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                ArgumentNullException.ThrowIfNull(buffer);
                var copied = 0;
                while (this.prefixOffset < this.prefixLength && copied < count)
                {
                    buffer[offset + copied] = this.prefix[this.prefixOffset];
                    this.prefixOffset++;
                    copied++;
                }

                if (copied == count)
                    return copied;

                return copied + this.inner.Read(buffer, offset + copied, count - copied);
            }

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin)
                => throw new NotSupportedException();

            public override void SetLength(long value)
                => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count)
                => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                base.Dispose(disposing);
            }
        }
    }
}
