using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// The stanza encoding the age plugin protocol shares with the age client: the
    /// same <c>-&gt; type arg</c> line and 64-column body as an age header, over binary
    /// streams rather than text.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A stanza body can be a file key or another secret. The encoded Base64 text is
    /// an immutable <see cref="string"/>, so it cannot be cleared; this writer creates
    /// the encoded text once per body and writes spans of it rather than taking
    /// substrings, and the byte buffers it controls are zeroed before returning.
    /// </para>
    /// <para>
    /// Reading keeps the decoded body bytes, which the caller owns, and zeroes the
    /// line buffer and the per-line decoded copy it no longer needs.
    /// </para>
    /// </remarks>
    internal static class AgePluginWire
    {
        /// <summary>The Base64 body line width the protocol fixes.</summary>
        private const int BodyColumns = 64;

        /// <summary>The bytes one full body line decodes to.</summary>
        private const int BodyBytesPerLine = 48;

        /// <summary>The largest number of arguments a plugin stanza may carry.</summary>
        private const int MaxArguments = 128;

        /// <summary>The largest stanza body a peer can make this process assemble.</summary>
        private const int MaxBodyBytes = 16 * 1024 * 1024;

        /// <summary>The largest stanza line a peer can make this process buffer.</summary>
        private const int MaxLineBytes = 2 * 1024 * 1024;

        /// <summary>
        /// Writes one stanza.
        /// </summary>
        /// <param name="output">The protocol output.</param>
        /// <param name="stanza">The stanza to write.</param>
        /// <exception cref="AgePluginWireException">
        /// The stanza type or an argument is not printable ASCII without spaces, or the
        /// stanza exceeds the argument or body bounds.
        /// </exception>
        public static void Write(TextWriter output, Stanza stanza)
        {
            ArgumentNullException.ThrowIfNull(output);
            ValidateToken(stanza.Type, "stanza type");

            var opening = new StringBuilder();
            opening.Append("-> ").Append(stanza.Type);
            foreach (var argument in stanza.Args)
            {
                ValidateToken(argument, "stanza argument");
                opening.Append(' ').Append(argument);
            }

            if (stanza.Args.Length > MaxArguments)
                throw new AgePluginWireException("The stanza has too many arguments.");

            if (stanza.Body.Length > MaxBodyBytes)
                throw new AgePluginWireException("The stanza body is too large.");

            opening.Append('\n');
            output.Write(opening.ToString());

            // The Base64 text is an immutable string and cannot be wiped. It is
            // created once here by AgeBase64.Encode, and the writer below sends spans
            // of it rather than making substring copies of the body.
            var encoded = AgeBase64.Encode(stanza.Body);
            for (var offset = 0; offset < encoded.Length; offset += BodyColumns)
            {
                var length = Math.Min(BodyColumns, encoded.Length - offset);
                output.Write(encoded.AsSpan(offset, length));
                if (length == BodyColumns)
                    output.Write('\n');
            }

            output.Write('\n');
            output.Flush();
        }

        /// <summary>
        /// Reads one stanza.
        /// </summary>
        /// <param name="input">The protocol input.</param>
        /// <returns>The stanza read.</returns>
        /// <exception cref="EndOfStreamException">The peer ended mid stanza.</exception>
        /// <exception cref="AgePluginWireException">The stanza is malformed.</exception>
        public static Stanza Read(Stream input)
        {
            ArgumentNullException.ThrowIfNull(input);
            var opening = ReadLine(input, MaxLineBytes);
            if (!opening.StartsWith("-> ", StringComparison.Ordinal))
                throw new AgePluginWireException("The stanza opening line is malformed.");

            var fields = opening[3..].Split(' ', StringSplitOptions.None);
            if (fields.Length == 0 || fields.Length > MaxArguments + 1)
                throw new AgePluginWireException("The stanza has an invalid argument count.");

            foreach (var field in fields)
                ValidateToken(field, "stanza field");

            var body = ReadBody(input);
            return new Stanza(fields[0], fields[1..], body);
        }

        /// <summary>
        /// Writes a grease stanza, or nothing at all, as the protocol requires a client
        /// to do before it sends a real one.
        /// </summary>
        /// <param name="output">The protocol output.</param>
        public static void WriteGrease(TextWriter output)
        {
            if (Random.Shared.Next(3) == 0)
                return;

            WriteGreaseCore(output);
        }

        /// <summary>
        /// Writes a grease stanza unconditionally, which is what a test needs when it
        /// is asserting that a peer tolerates one.
        /// </summary>
        /// <param name="output">The protocol output.</param>
        public static void WriteGreaseAlways(TextWriter output)
        {
            WriteGreaseCore(output);
        }

        private static void WriteGreaseCore(TextWriter output)
        {
            var type = "grease-" +
                Random.Shared.Next().ToString(
                    "x8",
                    System.Globalization.CultureInfo.InvariantCulture);
            var arguments = new string[Random.Shared.Next(3)];
            for (var i = 0; i < arguments.Length; i++)
            {
                arguments[i] = Random.Shared.Next(100).ToString(
                    System.Globalization.CultureInfo.InvariantCulture);
            }

            byte[]? body = null;
            if (Random.Shared.Next(2) == 0)
            {
                body = new byte[Random.Shared.Next(100)];
                System.Security.Cryptography.RandomNumberGenerator.Fill(body);
            }

            Write(output, new Stanza(type, arguments, body ?? []));
        }

        private static byte[] ReadBody(Stream input)
        {
            using var body = new MemoryStream();
            try
            {
                while (true)
                {
                    var line = ReadLine(input, MaxLineBytes);
                    if (line.Length > BodyColumns)
                        throw new AgePluginWireException("A stanza body line is too long.");

                    byte[] decoded;
                    try
                    {
                        decoded = AgeBase64.Decode(line);
                    }
                    catch (FormatException exception)
                    {
                        throw new AgePluginWireException("A stanza body line is invalid.", exception);
                    }

                    try
                    {
                        if (decoded.Length > BodyBytesPerLine)
                            throw new AgePluginWireException("A stanza body line is too long.");

                        if (body.Length + decoded.Length > MaxBodyBytes)
                            throw new AgePluginWireException("The stanza body is too large.");

                        body.Write(decoded, 0, decoded.Length);
                        if (decoded.Length < BodyBytesPerLine)
                            return body.ToArray();
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(decoded);
                    }
                }
            }
            finally
            {
                if (body.TryGetBuffer(out var buffer) && buffer.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(
                        buffer.Array.AsSpan(buffer.Offset, (int)body.Length));
                }
            }
        }

        private static string ReadLine(Stream input, int maximumLength)
        {
            using var line = new MemoryStream();
            try
            {
                while (true)
                {
                    var value = input.ReadByte();
                    if (value < 0)
                    {
                        throw new EndOfStreamException("The plugin ended before a complete stanza.");
                    }

                    if (value == '\n')
                        return Encoding.ASCII.GetString(line.GetBuffer(), 0, (int)line.Length);

                    if (value == '\r' || value > 0x7f)
                        throw new AgePluginWireException("A stanza line contains a non-ASCII character.");

                    if (line.Length >= maximumLength)
                        throw new AgePluginWireException("A stanza line is too long.");

                    line.WriteByte((byte)value);
                }
            }
            finally
            {
                if (line.TryGetBuffer(out var buffer) && buffer.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(
                        buffer.Array.AsSpan(buffer.Offset, (int)line.Length));
                }
            }
        }

        private static void ValidateToken(string value, string description)
        {
            if (string.IsNullOrEmpty(value))
                throw new AgePluginWireException($"The {description} is empty.");

            foreach (var character in value)
            {
                if (character < 33 || character > 126)
                    throw new AgePluginWireException($"The {description} is invalid.");
            }
        }
    }

    /// <summary>
    /// A stanza on the plugin wire is malformed: a bad token, a bad body line, or a
    /// line that exceeds the bounds.
    /// </summary>
    internal sealed class AgePluginWireException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginWireException"/> class.
        /// </summary>
        /// <param name="message">What is wrong with the stanza.</param>
        public AgePluginWireException(string message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginWireException"/> class.
        /// </summary>
        /// <param name="message">What is wrong with the stanza.</param>
        /// <param name="innerException">The failure underneath, usually a Base64 one.</param>
        public AgePluginWireException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
