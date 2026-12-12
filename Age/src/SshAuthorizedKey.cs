using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// One key out of an <c>authorized_keys</c> file: the declared type, and the
    /// Base64 of the SSH wire key.
    /// </summary>
    /// <remarks>
    /// Options and comments are accepted and discarded, which is what
    /// <c>ssh.ParseAuthorizedKey</c> does. The declared type is still checked against
    /// the type the wire key carries, because a mismatch is a malformed line rather
    /// than a policy decision.
    /// </remarks>
    internal sealed class SshAuthorizedKey
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="SshAuthorizedKey"/> class.
        /// </summary>
        /// <param name="type">The SSH key type, for example <c>ssh-ed25519</c>.</param>
        /// <param name="encodedKey">The Base64 of the SSH wire key.</param>
        private SshAuthorizedKey(string type, string encodedKey)
        {
            this.Type = type;
            this.EncodedKey = encodedKey;
        }

        /// <summary>
        /// Gets the SSH key type as it was declared on the line.
        /// </summary>
        internal string Type
        {
            get;
        }

        /// <summary>
        /// Gets the Base64 of the SSH wire key.
        /// </summary>
        internal string EncodedKey
        {
            get;
        }

        /// <summary>
        /// Reads the first usable key out of an <c>authorized_keys</c> file, skipping
        /// blank lines and comments.
        /// </summary>
        /// <param name="text">The file text, or a single line of it.</param>
        /// <returns>The first key that parses.</returns>
        /// <exception cref="FormatException">
        /// No line parsed, and the failure from the last line that was tried is the
        /// inner exception.
        /// </exception>
        internal static SshAuthorizedKey Parse(string text)
        {
            ArgumentNullException.ThrowIfNull(text);
            Exception? lastError = null;
            foreach (var rawLine in text.Split('\n'))
            {
                var line = rawLine.Trim('\r', ' ', '\t');
                if (line.Length == 0 || line[0] == '#')
                    continue;

                if (TryParseLine(line, out var key, out var error))
                    return key!;

                lastError = error;
            }

            throw new FormatException(
                "The SSH authorized key is invalid.",
                lastError);
        }

        /// <summary>
        /// Renders the key as the two field <c>type base64</c> text the SSH key parsers
        /// take, dropping the options and the comment.
        /// </summary>
        /// <returns>The public key text.</returns>
        internal string ToPublicKeyText()
        {
            return this.Type + " " + this.EncodedKey;
        }

        private static bool TryParseLine(
            string line,
            out SshAuthorizedKey? key,
            out Exception? error)
        {
            key = null;
            error = null;
            var firstSeparator = line.IndexOfAny([' ', '\t']);
            if (firstSeparator < 0)
            {
                error = new FormatException("The SSH authorized key is missing fields.");
                return false;
            }

            if (TryParseEncodedKey(line[(firstSeparator + 1)..], out var directKey, out error) &&
                string.Equals(line[..firstSeparator], directKey!.Type, StringComparison.Ordinal))
            {
                key = directKey;
                return true;
            }

            if (!TryParseOptions(line, out var keyFields, out error))
                return false;

            if (!TryParseKeyFields(keyFields, out var optionKey, out error))
                return false;

            var optionSeparator = keyFields.IndexOfAny([' ', '\t']);
            if (optionSeparator < 0 ||
                !string.Equals(
                    keyFields[..optionSeparator],
                    optionKey!.Type,
                    StringComparison.Ordinal))
            {
                error = new FormatException("The SSH authorized key type does not match its wire key.");
                return false;
            }

            key = optionKey!;
            return true;
        }

        private static bool TryParseOptions(
            string line,
            out string keyFields,
            out Exception? error)
        {
            keyFields = string.Empty;
            error = null;
            var quoted = false;
            var escaped = false;
            var optionEnd = -1;
            for (var index = 0; index < line.Length; index++)
            {
                var value = line[index];
                if (escaped)
                {
                    escaped = false;
                    continue;
                }

                if (quoted && value == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (value == '"')
                {
                    quoted = !quoted;
                    continue;
                }

                if (!quoted && (value == ' ' || value == '\t'))
                {
                    optionEnd = index;
                    break;
                }
            }

            if (optionEnd <= 0 || quoted)
            {
                error = new FormatException("The SSH authorized key options are invalid.");
                return false;
            }

            var keyStart = optionEnd;
            while (keyStart < line.Length && (line[keyStart] == ' ' || line[keyStart] == '\t'))
                keyStart++;

            var typeEnd = line.IndexOfAny([' ', '\t'], keyStart);
            if (typeEnd < 0)
            {
                error = new FormatException("The SSH authorized key is missing its type.");
                return false;
            }

            keyFields = line[keyStart..].Trim();
            return true;
        }

        private static bool TryParseKeyFields(
            string fields,
            out SshAuthorizedKey? key,
            out Exception? error)
        {
            key = null;
            error = null;
            var trimmed = fields.AsSpan().Trim();
            var separator = trimmed.IndexOfAny(' ', '\t');
            if (separator <= 0)
            {
                error = new FormatException("The SSH authorized key is missing its type.");
                return false;
            }

            var declaredType = trimmed[..separator].ToString();
            if (!TryParseEncodedKey(
                    trimmed[(separator + 1)..].ToString(),
                    out var parsed,
                    out error))
                return false;

            if (!string.Equals(declaredType, parsed!.Type, StringComparison.Ordinal))
            {
                error = new FormatException("The SSH authorized key type does not match its wire key.");
                return false;
            }

            key = parsed;
            return true;
        }

        private static bool TryParseEncodedKey(
            string fields,
            out SshAuthorizedKey? key,
            out Exception? error)
        {
            key = null;
            error = null;
            var trimmed = fields.AsSpan().Trim();
            var encodedEnd = trimmed.IndexOfAny(' ', '\t');
            var encoded = (encodedEnd < 0 ? trimmed : trimmed[..encodedEnd]).ToString();
            if (encoded.Length == 0)
            {
                error = new FormatException("The SSH authorized key is missing its key data.");
                return false;
            }

            byte[] wire;
            try
            {
                wire = Convert.FromBase64String(encoded);
            }
            catch (FormatException exception)
            {
                error = new FormatException("The SSH authorized key data is invalid.", exception);
                return false;
            }

            try
            {
                var reader = new SshRsaKey.SshWireReader(wire);
                var embeddedType = Encoding.ASCII.GetString(reader.ReadString());
                key = new SshAuthorizedKey(embeddedType, encoded);
                return true;
            }
            catch (Exception exception) when (exception is FormatException or OverflowException)
            {
                error = exception;
                return false;
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(wire);
            }
        }
    }
}
