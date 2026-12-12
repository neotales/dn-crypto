using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Parses native age identity and recipient files.
    /// </summary>
    /// <remarks>
    /// Identity and recipient files contain one key per line. empty lines and
    /// lines whose first character is <c>#</c> are ignored. This parser supports
    /// native X25519 and ML-KEM-768 X25519 hybrid keys; SSH, plugin, and tag lines
    /// are rejected.
    /// <example>
    /// <code lang="csharp">
    /// using var identities = new MemoryStream(Encoding.UTF8.GetBytes(keyFile));
    /// var parsed = AgeParser.ParseIdentities(identities);
    /// </code>
    /// </example>
    /// </remarks>
    public static class AgeParser
    {
        private const int MaximumInputBytes = 16 * 1024 * 1024;
        private const string IdentityPrefix = "AGE-SECRET-KEY-1";
        private const string PqIdentityPrefix = "AGE-SECRET-KEY-PQ-1";
        private const string RecipientPrefix = "age1";
        private const string PqRecipientPrefix = "age1pq1";
        private static readonly UTF8Encoding strictUtf8 = new(false, true);

        /// <summary>
        /// Parses native age identity lines from a stream.
        /// </summary>
        /// <param name="input">The UTF-8 identity file stream.</param>
        /// <returns>The parsed native identities in file order.</returns>
        /// <exception cref="ArgumentNullException">
        /// Thrown when <paramref name="input"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="FormatException">
        /// Thrown when the input is too large, is not valid UTF-8, contains an
        /// invalid line, or contains no identities.
        /// </exception>
        public static IReadOnlyList<AgeIdentity> ParseIdentities(Stream input)
        {
            ArgumentNullException.ThrowIfNull(input);
            var text = ReadText(input, "identities");
            var identities = new List<AgeIdentity>();
            foreach (var (lineNumber, start, end) in EnumerateLines(text))
            {
                var line = text.AsSpan(start, end - start);
                if (IsIgnored(line))
                    continue;

                if (!line.StartsWith(IdentityPrefix, StringComparison.Ordinal) &&
                    !line.StartsWith(PqIdentityPrefix, StringComparison.Ordinal))
                {
                    throw CreateLineException(lineNumber, "unknown identity type");
                }

                try
                {
                    identities.Add(ParseIdentity(line));
                }
                catch (FormatException)
                {
                    throw CreateLineException(lineNumber, "malformed secret key");
                }
            }

            if (identities.Count == 0)
                throw new FormatException("no identities found");

            return identities;
        }

        /// <summary>
        /// Parses native age recipient lines from a stream.
        /// </summary>
        /// <param name="input">The UTF-8 recipient file stream.</param>
        /// <returns>The parsed native recipients in file order.</returns>
        /// <exception cref="ArgumentNullException">
        /// Thrown when <paramref name="input"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="FormatException">
        /// Thrown when the input is too large, is not valid UTF-8, contains an
        /// invalid line, or contains no recipients.
        /// </exception>
        public static IReadOnlyList<AgeRecipient> ParseRecipients(Stream input)
        {
            ArgumentNullException.ThrowIfNull(input);
            var text = ReadText(input, "recipients");
            var recipients = new List<AgeRecipient>();
            foreach (var (lineNumber, start, end) in EnumerateLines(text))
            {
                var line = text.AsSpan(start, end - start);
                if (IsIgnored(line))
                    continue;

                if (!line.StartsWith(RecipientPrefix, StringComparison.Ordinal) &&
                    !line.StartsWith(PqRecipientPrefix, StringComparison.Ordinal))
                {
                    throw CreateLineException(lineNumber, "unknown recipient type");
                }

                try
                {
                    recipients.Add(ParseRecipient(line));
                }
                catch (FormatException)
                {
                    throw CreateLineException(lineNumber, "malformed recipient");
                }
            }

            if (recipients.Count == 0)
                throw new FormatException("no recipients found");

            return recipients;
        }

        private static AgeIdentity ParseIdentity(ReadOnlySpan<char> line)
        {
            if (line.StartsWith(PqIdentityPrefix, StringComparison.Ordinal))
            {
                return MlKem768X25519AgeIdentity.Parse(line.ToString());
            }

            return AgeIdentity.FromPrivateKey(line.ToString());
        }

        private static AgeRecipient ParseRecipient(ReadOnlySpan<char> line)
        {
            if (line.StartsWith(PqRecipientPrefix, StringComparison.Ordinal))
            {
                return MlKem768X25519AgeRecipient.Parse(line.ToString());
            }

            return AgeRecipient.FromPublicKey(line.ToString());
        }

        private static string ReadText(Stream input, string fileKind)
        {
            using var content = new MemoryStream();
            var buffer = new byte[81920];
            var count = 0;
            while (true)
            {
                var remaining = MaximumInputBytes - count;
                var read = input.Read(buffer, 0, Math.Min(buffer.Length, remaining + 1));
                if (read == 0)
                    break;

                if (read > remaining)
                    throw new FormatException($"{fileKind} file is too long.");

                content.Write(buffer, 0, read);
                count += read;
            }

            var bytes = content.GetBuffer();
            try
            {
                return strictUtf8.GetString(bytes, 0, count);
            }
            catch (DecoderFallbackException)
            {
                throw new FormatException($"{fileKind} file is not valid UTF-8.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes.AsSpan(0, count));
            }
        }

        private static IEnumerable<(int lineNumber, int start, int end)> EnumerateLines(
            string text)
        {
            var start = 0;
            var lineNumber = 1;
            for (var index = 0; index < text.Length; index++)
            {
                if (text[index] != '\n')
                    continue;

                var end = index;
                if (end > start && text[end - 1] == '\r')
                    end--;

                yield return (lineNumber, start, end);
                lineNumber++;
                start = index + 1;
            }

            if (start < text.Length)
            {
                var end = text.Length;
                if (end > start && text[end - 1] == '\r')
                    end--;

                yield return (lineNumber, start, end);
            }
        }

        private static bool IsIgnored(ReadOnlySpan<char> line)
        {
            return line.IsEmpty || line[0] == '#';
        }

        private static FormatException CreateLineException(int lineNumber, string reason)
        {
            return new FormatException($"error at line {lineNumber}: {reason}");
        }
    }
}
