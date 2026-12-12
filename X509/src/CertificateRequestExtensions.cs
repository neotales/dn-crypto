using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Neotales.Crypto.X509
{

    /// <summary>
    /// PEM export for a <see cref="CertificateRequest"/>.
    /// </summary>
    public static class CertificateRequestExtensions
    {
        /// <summary>
        /// Exports a request as a PEM certificate signing request.
        /// </summary>
        /// <param name="request">The request to export.</param>
        /// <param name="generator">
        /// The signature generator to sign with, or <see langword="null"/> for the
        /// request's own key.
        /// </param>
        /// <returns>
        /// The request in PEM form, with a <c>CERTIFICATE REQUEST</c> label.
        /// </returns>
        /// <remarks>
        /// A request carries no certificate, so the private key never appears in the
        /// output and the text is safe to publish.
        /// </remarks>
        public static string ExportToPem(this CertificateRequest request, X509SignatureGenerator? generator = null)
        {
            byte[] pkcs10 = generator is null ?
                request.CreateSigningRequest() :
                request.CreateSigningRequest(generator);

            var builder = new StringBuilder();

            builder.AppendLine("-----BEGIN CERTIFICATE REQUEST-----");

            string base64 = Convert.ToBase64String(pkcs10);

            int offset = 0;
            const int lineLength = 64;

            while (offset < base64.Length)
            {
                int lineEnd = Math.Min(offset + lineLength, base64.Length);
                builder.Append(base64, offset, lineEnd - offset).AppendLine();
                offset = lineEnd;
            }

            builder.AppendLine("-----END CERTIFICATE REQUEST-----");
            var result = builder.ToString();
            builder.Clear();
            return result;
        }

        /// <summary>
        /// Reports whether a string is <see langword="null"/> or only whitespace.
        /// </summary>
        /// <param name="value">The string to test.</param>
        /// <returns>
        /// <see langword="false"/> when <paramref name="value"/> is <see langword="null"/>
        /// or contains only whitespace; <see langword="true"/> otherwise.
        /// </returns>
        internal static bool IsNullOrWhiteSpace([NotNullWhen(false)] this string? value)
            => string.IsNullOrWhiteSpace(value);
    }
}
