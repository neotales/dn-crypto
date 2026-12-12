using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// The labelled PEM block reader the SSH and RSA key importers share.
    /// </summary>
    internal static class Pem
    {
        /// <summary>
        /// Decodes the first PEM block carrying the given label.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <param name="label">The block label, without the dashes.</param>
        /// <returns>The decoded DER bytes.</returns>
        /// <exception cref="FormatException">
        /// The block is missing or its body is not valid Base64.
        /// </exception>
        public static byte[] Decode(string pem, string label)
        {
            var begin = "-----BEGIN " + label + "-----";
            var end = "-----END " + label + "-----";
            var beginIndex = pem.IndexOf(begin, StringComparison.Ordinal);
            var endIndex = pem.IndexOf(end, StringComparison.Ordinal);
            if (beginIndex < 0 || endIndex < beginIndex)
                throw new FormatException("The PEM block is missing.");

            var base64 = pem[(beginIndex + begin.Length)..endIndex];
            var builder = new StringBuilder(base64.Length);
            foreach (var c in base64)
            {
                if (!char.IsWhiteSpace(c))
                    builder.Append(c);
            }

            return Convert.FromBase64String(builder.ToString());
        }
    }
}
