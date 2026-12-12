namespace Neotales.Age
{

    /// <summary>
    /// The unpadded, canonical Base64 the age header format uses for every binary
    /// value it carries.
    /// </summary>
    internal static class AgeBase64
    {
        /// <summary>
        /// Encodes bytes as Base64 with the padding removed.
        /// </summary>
        /// <param name="bytes">The bytes to encode.</param>
        /// <returns>The unpadded Base64 text.</returns>
        public static string Encode(ReadOnlySpan<byte> bytes)
        {
            return Convert.ToBase64String(bytes).TrimEnd('=');
        }

        /// <summary>
        /// Decodes an unpadded Base64 value and refuses anything that is not the one
        /// canonical encoding of those bytes.
        /// </summary>
        /// <param name="value">The unpadded Base64 text.</param>
        /// <returns>The decoded bytes.</returns>
        /// <exception cref="FormatException">
        /// The value is padded, has an impossible length, or is not canonical.
        /// </exception>
        public static byte[] Decode(string value)
        {
            if (value.Contains('=', StringComparison.Ordinal))
                throw new FormatException("Padded base64 is not valid in age headers.");

            var padded = (value.Length % 4) switch
            {
                0 => value,
                2 => value + "==",
                3 => value + "=",
                _ => throw new FormatException("The base64 value has invalid length."),
            };

            var bytes = Convert.FromBase64String(padded);
            if (!string.Equals(Encode(bytes), value, StringComparison.Ordinal))
                throw new FormatException("The base64 value is not canonical.");

            return bytes;
        }
    }
}
