using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Encodes and decodes the age ASCII armor format.
    /// </summary>
    public static partial class AgeArmor
    {
        /// <summary>
        /// The opening delimiter of an age ASCII-armored file.
        /// </summary>
        public const string Begin = "-----BEGIN AGE ENCRYPTED FILE-----";

        /// <summary>
        /// The closing delimiter of an age ASCII-armored file.
        /// </summary>
        public const string End = "-----END AGE ENCRYPTED FILE-----";

        private const int LineLength = 64;
        private const int LineBytes = (LineLength / 4) * 3;
        private const int MaximumWhitespace = 1024;

        /// <summary>
        /// Encodes a binary age file as strict ASCII armor.
        /// </summary>
        /// <param name="binary">The binary age file, header and payload.</param>
        /// <returns>The armored form, with a 64-column body and a trailing newline.</returns>
        public static string Encode(ReadOnlySpan<byte> binary)
        {
            var body = Convert.ToBase64String(binary);
            var builder = new StringBuilder(
                Begin.Length + End.Length + body.Length + 8);
            builder.Append(Begin).Append('\n');
            for (var index = 0; index < body.Length; index += LineLength)
            {
                var remaining = Math.Min(LineLength, body.Length - index);
                builder.Append(body, index, remaining).Append('\n');
            }

            builder.Append(End).Append('\n');
            return builder.ToString();
        }

        /// <summary>
        /// Decodes a strict age ASCII-armored file.
        /// </summary>
        /// <param name="armored">The armored text.</param>
        /// <returns>The binary age file.</returns>
        /// <exception cref="FormatException">The armor is malformed.</exception>
        /// <exception cref="AgeException">The armor is not a complete age file.</exception>
        public static byte[] Decode(ReadOnlySpan<char> armored)
        {
            return Decode(armored, AgeReadOptions.Default);
        }

        /// <summary>
        /// Decodes a strict age ASCII-armored file.
        /// </summary>
        /// <param name="armored">The armored text.</param>
        /// <param name="options">The bounds applied while parsing.</param>
        /// <returns>The binary age file.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
        /// <exception cref="FormatException">The armor is malformed.</exception>
        /// <exception cref="AgeException">The armor is not a complete age file.</exception>
        public static byte[] Decode(ReadOnlySpan<char> armored, AgeReadOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            if (armored.Length > MaximumArmoredCharacters(options))
            {
                throw new AgeException("The armored age file exceeds the configured size limit.");
            }

            var offset = 0;
            var foundBegin = false;
            long removedWhitespace = 0;
            while (TryReadLine(armored, ref offset, out var start, out var length))
            {
                var line = armored.Slice(start, length);
                if (IsWhitespaceOnly(line))
                {
                    removedWhitespace += (long)Encoding.UTF8.GetByteCount(line) + 1;
                    if (removedWhitespace > MaximumWhitespace)
                    {
                        throw new FormatException(
                            "The armored age file has too much leading whitespace.");
                    }

                    continue;
                }

                if (!line.SequenceEqual(Begin.AsSpan()))
                {
                    throw new FormatException("The armored age file is missing the begin marker.");
                }

                foundBegin = true;
                break;
            }

            if (!foundBegin)
            {
                throw new FormatException("The armored age file is missing the begin marker.");
            }

            if (!TryReadLine(armored, ref offset, out var bodyStart, out var bodyLength))
            {
                throw new FormatException("The armored age file is missing the end marker.");
            }

            var bodyLine = armored.Slice(bodyStart, bodyLength);
            if (bodyLine.SequenceEqual(End.AsSpan()))
            {
                ValidateTrailing(armored, offset);
                return [];
            }

            var maximumBinaryBytes = (long)options.MaxPayloadBytes + options.MaxHeaderBytes;
            using var binary = new MemoryStream();
            while (true)
            {
                var decodedLength = AppendBodyLine(
                    binary,
                    bodyLine,
                    maximumBinaryBytes);
                if (!TryReadLine(armored, ref offset, out var nextStart, out var nextLength))
                {
                    throw new FormatException("The armored age file is missing the end marker.");
                }

                var nextLine = armored.Slice(nextStart, nextLength);
                if (nextLine.SequenceEqual(End.AsSpan()))
                {
                    ValidateTrailing(armored, offset);
                    break;
                }

                if (decodedLength < LineBytes)
                {
                    throw new FormatException("The armored age file has an invalid closing line.");
                }

                bodyLine = nextLine;
            }

            return binary.ToArray();
        }

        /// <summary>
        /// Reports whether a stream prefix opens an age ASCII-armored file.
        /// </summary>
        /// <param name="prefix">The first bytes read from the stream.</param>
        /// <returns><see langword="true"/> when the armor marker follows at most the permitted whitespace.</returns>
        internal static bool StartsWithBeginMarker(ReadOnlySpan<byte> prefix)
        {
            var text = Encoding.UTF8.GetString(prefix);
            var offset = 0;
            long removedWhitespace = 0;
            while (TryReadLine(text.AsSpan(), ref offset, out var start, out var length))
            {
                var line = text.AsSpan(start, length);
                if (IsWhitespaceOnly(line))
                {
                    removedWhitespace += (long)Encoding.UTF8.GetByteCount(line) + 1;
                    if (removedWhitespace > MaximumWhitespace)
                    {
                        return false;
                    }

                    continue;
                }

                return line.SequenceEqual(Begin.AsSpan());
            }

            return false;
        }

        /// <summary>
        /// Gets the number of leading bytes that have to be read before the armor
        /// marker can be decided: the opening delimiter and the whitespace permitted
        /// before it.
        /// </summary>
        internal static int DetectionPrefixLength
        {
            get
            {
                return (MaximumWhitespace * 2) + Begin.Length;
            }
        }

        /// <summary>
        /// Computes the largest armored text the bounds in <paramref name="options"/>
        /// can produce, so a caller can refuse an oversized file before reading it.
        /// </summary>
        /// <param name="options">The bounds applied while parsing.</param>
        /// <returns>The maximum armored character count.</returns>
        internal static int MaximumArmoredCharacters(AgeReadOptions options)
        {
            var binary = (long)options.MaxPayloadBytes + options.MaxHeaderBytes;
            var encoded = ((binary + 2) / 3) * 4;
            var lines = (encoded + LineLength - 1) / LineLength;

            // Account for bounded surrounding whitespace and CRLF line endings.
            var total = (long)Begin.Length + End.Length + encoded + (2 * lines) +
                (4L * MaximumWhitespace) + 1;
            if (total > int.MaxValue)
            {
                return int.MaxValue;
            }

            return (int)total;
        }

        /// <summary>
        /// Decodes one body line into the binary buffer.
        /// </summary>
        /// <param name="binary">The binary file being assembled.</param>
        /// <param name="line">The armor body line.</param>
        /// <param name="maximumBinaryBytes">The ceiling on the assembled binary size.</param>
        /// <returns>The number of bytes the line decoded to.</returns>
        private static int AppendBodyLine(
            MemoryStream binary,
            ReadOnlySpan<char> line,
            long maximumBinaryBytes)
        {
            if (line.IsEmpty)
            {
                throw new FormatException("The armored age file has an empty body line.");
            }

            if (line.Length > LineLength)
            {
                throw new FormatException("The armored age file has an invalid line length.");
            }

            if (line.IndexOf('\r') >= 0 || line.IndexOf('\n') >= 0)
            {
                throw new FormatException(
                    "The armored age file contains an unexpected newline character.");
            }

            var decoded = DecodeBase64Line(line);
            if (decoded.Length > maximumBinaryBytes - binary.Length)
            {
                throw new AgeException("The armored age file exceeds the configured size limit.");
            }

            binary.Write(decoded, 0, decoded.Length);
            return decoded.Length;
        }

        private static byte[] DecodeBase64Line(ReadOnlySpan<char> line)
        {
            if (line.Length % 4 != 0)
            {
                throw new FormatException("The armored age file is not valid padded Base64.");
            }

            var encoded = line.ToString();
            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(encoded);
            }
            catch (FormatException exception)
            {
                throw new FormatException("The armored age file is not valid Base64.", exception);
            }

            if (!string.Equals(Convert.ToBase64String(decoded), encoded, StringComparison.Ordinal))
            {
                throw new FormatException("The armored age file is not canonical Base64.");
            }

            return decoded;
        }

        private static bool TryReadLine(
            ReadOnlySpan<char> text,
            ref int offset,
            out int start,
            out int length)
        {
            if (offset >= text.Length)
            {
                start = 0;
                length = 0;
                return false;
            }

            start = offset;
            var newline = text[offset..].IndexOf('\n');
            if (newline < 0)
            {
                length = text.Length - start;
                offset = text.Length;
            }
            else
            {
                length = newline;
                offset += newline + 1;
            }

            if (length > 0 && text[start + length - 1] == '\r')
            {
                length--;
            }

            return true;
        }

        private static bool IsWhitespaceOnly(ReadOnlySpan<char> value)
        {
            for (var index = 0; index < value.Length; index++)
            {
                if (!char.IsWhiteSpace(value[index]))
                {
                    return false;
                }
            }

            return true;
        }

        private static void ValidateTrailing(ReadOnlySpan<char> armored, int offset)
        {
            var trailing = armored[offset..];
            if (trailing.IsEmpty)
            {
                return;
            }

            var trailingBytes = Encoding.UTF8.GetByteCount(trailing);
            if (trailingBytes >= MaximumWhitespace)
            {
                throw new FormatException("The armored age file has too much trailing whitespace.");
            }

            for (var index = 0; index < trailing.Length; index++)
            {
                if (!char.IsWhiteSpace(trailing[index]))
                {
                    throw new FormatException("The armored age file has trailing data.");
                }
            }
        }
    }
}
