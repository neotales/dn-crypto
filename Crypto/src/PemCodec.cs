using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides bounded, single-block PEM encoding and decoding.
    /// </summary>
    public static class PemCodec
    {
        /// <summary>
        /// Gets the largest DER payload accepted by this codec.
        /// </summary>
        public const int MaximumDecodedLength = 1024 * 1024;

        /// <summary>
        /// Encodes one DER payload with the supplied PEM label.
        /// </summary>
        /// <param name="label">The PEM label, without the hyphens, for example <c>PUBLIC KEY</c>.</param>
        /// <param name="der">The DER bytes to encode.</param>
        /// <returns>The PEM text, with sixty-four base64 characters per line.</returns>
        public static string Encode(ReadOnlySpan<char> label, ReadOnlySpan<byte> der)
        {
            ValidateLabel(label);
            ValidateDecodedLength(der.Length, nameof(der));
            return new string(PemEncoding.Write(label, der));
        }

        /// <summary>
        /// Decodes exactly one PEM block with the supplied label.
        /// </summary>
        /// <remarks>
        /// The returned DER is caller-owned. Clear it when it contains private material.
        /// </remarks>
        /// <param name="pem">The PEM text to decode.</param>
        /// <param name="expectedLabel">The label the text must carry, without the hyphens.</param>
        /// <returns>The decoded bytes, in a new array.</returns>
        public static byte[] Decode(ReadOnlySpan<char> pem, ReadOnlySpan<char> expectedLabel)
        {
            ValidateLabel(expectedLabel);
            var fields = PemEncoding.Find(pem);

            if (!pem[fields.Label].SequenceEqual(expectedLabel))
            {
                throw new ArgumentException("PEM label does not match the expected label.", nameof(pem));
            }

            if (!IsWhiteSpace(pem[..fields.Location.Start.Value]) ||
                !IsWhiteSpace(pem[fields.Location.End.Value..]))
            {
                throw new ArgumentException("PEM input must contain exactly one block.", nameof(pem));
            }

            ValidateDecodedLength(fields.DecodedDataLength, nameof(pem));
            var decoded = new byte[fields.DecodedDataLength];

            if (!Convert.TryFromBase64Chars(pem[fields.Base64Data], decoded, out var written) ||
                written != decoded.Length)
            {
                CryptographicOperations.ZeroMemory(decoded);
                throw new ArgumentException("PEM payload is not valid base64.", nameof(pem));
            }

            return decoded;
        }

        /// <summary>
        /// Decodes exactly one PEM block containing exactly one DER value.
        /// </summary>
        /// <param name="pem">The PEM text to decode.</param>
        /// <param name="expectedLabel">The label the text must carry, without the hyphens.</param>
        /// <returns>The DER bytes, in a new array.</returns>
        public static byte[] DecodeDer(ReadOnlySpan<char> pem, ReadOnlySpan<char> expectedLabel)
        {
            var der = Decode(pem, expectedLabel);

            try
            {
                ValidateDer(der);
                return der;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(der);
                throw;
            }
        }

        /// <summary>
        /// Validates that data contains one bounded Distinguished Encoding Rules value.
        /// </summary>
        /// <param name="der">The DER bytes to validate.</param>
        public static void ValidateDer(ReadOnlySpan<byte> der)
        {
            ValidateDecodedLength(der.Length, nameof(der));
            var derCopy = der.ToArray();

            try
            {
                var reader = new AsnReader(derCopy, AsnEncodingRules.DER);
                reader.ReadEncodedValue();
                reader.ThrowIfNotEmpty();
            }
            catch (AsnContentException exception)
            {
                throw new ArgumentException("DER input must contain exactly one valid DER value.", nameof(der), exception);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derCopy);
            }
        }

        private static bool IsWhiteSpace(ReadOnlySpan<char> value)
        {
            foreach (var character in value)
            {
                if (!char.IsWhiteSpace(character))
                {
                    return false;
                }
            }

            return true;
        }

        private static void ValidateLabel(ReadOnlySpan<char> label)
        {
            if (label.IsEmpty || label.IndexOfAny('\r', '\n') >= 0)
            {
                throw new ArgumentException("PEM label must be non-empty and single-line.", nameof(label));
            }
        }

        private static void ValidateDecodedLength(int length, string parameterName)
        {
            if (length is < 1 or > MaximumDecodedLength)
            {
                throw new ArgumentOutOfRangeException(
                    parameterName,
                    $"PEM decoded data must be between 1 byte and {MaximumDecodedLength} bytes.");
            }
        }
    }
}
