using System.Globalization;

namespace Neotales.KeePass
{

    /// <summary>
    /// Reads and writes the two timestamp encodings a KDBX XML document may use.
    /// </summary>
    /// <remarks>
    /// KDBX 4 stores a timestamp as the Base64 of the same eight-byte little-endian
    /// second count the binary format uses. A document written by another tool may
    /// carry an ISO 8601 round-trip string instead, so both are read and which one to
    /// write is a parameter rather than a fixed choice.
    /// </remarks>
    internal static class KdbxXmlTime
    {
        /// <summary>
        /// Reads a timestamp, accepting either the Base64 second count or an ISO
        /// 8601 round-trip string.
        /// </summary>
        /// <param name="value">The attribute or element text.</param>
        /// <returns>The timestamp, normalised to the instant it names.</returns>
        /// <exception cref="KdbxFormatException">
        /// <paramref name="value"/> is neither an eight-byte Base64 second count nor
        /// a parseable timestamp.
        /// </exception>
        public static DateTimeOffset Parse(string value)
        {
            try
            {
                var bytes = Convert.FromBase64String(value);
                if (bytes.Length == sizeof(long))
                {
                    return KdbxTimestamp.FromBytes(bytes);
                }
            }
            catch (FormatException)
            {
            }

            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var result))
            {
                return result;
            }

            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX XML timestamp.");
        }

        /// <summary>
        /// Writes a timestamp in the encoding the caller asked for.
        /// </summary>
        /// <param name="value">The timestamp. It is converted to UTC first.</param>
        /// <param name="base64">
        /// <see langword="true"/> for the Base64 second count KDBX 4 uses;
        /// <see langword="false"/> for the ISO 8601 round-trip string a KDBX 3
        /// document carries.
        /// </param>
        /// <returns>The text to write into the document.</returns>
        /// <exception cref="ArgumentException">
        /// <paramref name="value"/> is not a whole number of seconds. The KDBX
        /// timestamp has one-second precision, so a value with a fractional part
        /// cannot be written without losing it silently.
        /// </exception>
        public static string Format(DateTimeOffset value, bool base64)
        {
            if (!base64)
            {
                return value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            }

            Span<byte> bytes = stackalloc byte[sizeof(long)];
            KdbxTimestamp.WriteBytes(value, bytes);
            return Convert.ToBase64String(bytes);
        }
    }
}
