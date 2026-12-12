using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// The streaming entry points for the ASCII armor: a reader that decodes on
    /// demand and a writer that encodes on demand, so an armored file never has to be
    /// held in memory.
    /// </summary>
    public static partial class AgeArmor
    {
        /// <summary>
        /// Creates a streaming strict armor reader.
        /// </summary>
        /// <param name="input">The armored input stream.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A reader that yields the decoded binary stream.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var reader = AgeArmor.CreateReader(input);
        /// reader.CopyTo(output);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeArmorReader CreateReader(
            Stream input,
            AgeReadOptions? options = null)
        {
            return new AgeArmorReader(input, options);
        }

        /// <summary>
        /// Creates a streaming strict armor writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <returns>A writer that emits age ASCII armor.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var writer = AgeArmor.CreateWriter(output);
        /// writer.Write(binary);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeArmorWriter CreateWriter(Stream output)
        {
            return new AgeArmorWriter(output);
        }

        /// <summary>
        /// Creates a streaming strict armor reader.
        /// </summary>
        /// <param name="input">The armored input stream.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A reader that yields the decoded binary stream.</returns>
        public static AgeArmorReader NewReader(
            Stream input,
            AgeReadOptions? options = null)
        {
            return CreateReader(input, options);
        }

        /// <summary>
        /// Creates a streaming strict armor writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <returns>A writer that emits age ASCII armor.</returns>
        public static AgeArmorWriter NewWriter(Stream output)
        {
            return CreateWriter(output);
        }

        /// <summary>
        /// Creates a streaming strict armor reader.
        /// </summary>
        /// <param name="input">The armored input stream.</param>
        /// <param name="options">The age resource limits.</param>
        /// <returns>A reader that yields the decoded binary stream.</returns>
        public static AgeArmorReader Reader(
            Stream input,
            AgeReadOptions? options = null)
        {
            return CreateReader(input, options);
        }

        /// <summary>
        /// Creates a streaming strict armor writer.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <returns>A writer that emits age ASCII armor.</returns>
        public static AgeArmorWriter Writer(Stream output)
        {
            return CreateWriter(output);
        }

        /// <summary>
        /// Encodes a binary stream as strict age ASCII armor.
        /// </summary>
        /// <param name="input">The binary input stream.</param>
        /// <param name="output">The armored output stream.</param>
        public static void Encode(Stream input, Stream output)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            if (!input.CanRead)
            {
                throw new ArgumentException("The input stream is not readable.", nameof(input));
            }

            if (!output.CanWrite)
            {
                throw new ArgumentException("The output stream is not writable.", nameof(output));
            }

            using var writer = CreateWriter(output);
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var read = input.Read(buffer, 0, buffer.Length);
                if (read == 0)
                {
                    break;
                }

                writer.Write(buffer, 0, read);
            }

            writer.Complete();
        }

        /// <summary>
        /// Decodes a strict age ASCII-armored stream.
        /// </summary>
        /// <param name="input">The armored input stream.</param>
        /// <param name="output">The binary output stream.</param>
        /// <param name="options">The age resource limits.</param>
        public static void Decode(
            Stream input,
            Stream output,
            AgeReadOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            if (!input.CanRead)
            {
                throw new ArgumentException("The input stream is not readable.", nameof(input));
            }

            if (!output.CanWrite)
            {
                throw new ArgumentException("The output stream is not writable.", nameof(output));
            }

            using var reader = CreateReader(input, options);
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var read = reader.Read(buffer, 0, buffer.Length);
                if (read == 0)
                {
                    break;
                }

                WriteAll(output, buffer, 0, read);
            }
        }

        /// <summary>
        /// Writes an ASCII string to the armor stream.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="value">The text to write.</param>
        internal static void WriteAscii(Stream output, string value)
        {
            var bytes = Encoding.ASCII.GetBytes(value);
            WriteAll(output, bytes, 0, bytes.Length);
        }

        /// <summary>
        /// Writes a range of a buffer to the armor stream in a single call, so a
        /// partial write is never possible in the middle of a line.
        /// </summary>
        /// <param name="output">The destination stream.</param>
        /// <param name="buffer">The buffer to write from.</param>
        /// <param name="offset">The first byte to write.</param>
        /// <param name="count">The number of bytes to write.</param>
        internal static void WriteAll(
            Stream output,
            byte[] buffer,
            int offset,
            int count)
        {
            output.Write(buffer, offset, count);
        }
    }
}
