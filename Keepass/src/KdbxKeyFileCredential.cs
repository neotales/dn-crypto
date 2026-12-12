using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Neotales.KeePass
{

    /// <summary>
    /// A KeePass key file, as one hashed component of a composite key.
    /// </summary>
    /// <remarks>
    /// A key file has three accepted shapes, and the shape is decided by the bytes
    /// rather than by a flag: 32 raw bytes are the component as they stand; 64
    /// hexadecimal characters are decoded first, which is what KeePass 2 writes; and
    /// anything else is hashed with SHA-256, which is what KeePass 1 writes. A key
    /// file whose first non-whitespace byte is <c>&lt;</c> is XML and goes through
    /// <see cref="FromXml"/> instead.
    /// <para>
    /// The component is held in a buffer this type clears on disposal, and the
    /// buffers it builds along the way are cleared before it returns, including on
    /// the failure paths.
    /// </para>
    /// </remarks>
    public sealed class KdbxKeyFileCredential : IKdbxCredentialProvider, IDisposable
    {
        private byte[]? component;

        private KdbxKeyFileCredential(ReadOnlySpan<byte> component)
        {
            this.component = component.ToArray();
        }

        /// <summary>
        /// Reads a key file from raw bytes, deciding the shape from the length and
        /// the content.
        /// </summary>
        /// <param name="data">The key file's bytes.</param>
        /// <returns>The credential, which the caller is responsible for disposing.</returns>
        public static KdbxKeyFileCredential FromBytes(ReadOnlySpan<byte> data)
        {
            if (data.Length == 32)
            {
                return new KdbxKeyFileCredential(data);
            }

            byte[] allocated;
            if (data.Length == 64 && TryDecodeHex(data, out var hex))
            {
                allocated = hex;
            }
            else
            {
                allocated = SHA256.HashData(data);
            }

            KdbxMemoryTestHooks.TrackSensitiveBuffer(allocated);
            try
            {
                return new KdbxKeyFileCredential(allocated);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(allocated);
            }
        }

        /// <summary>
        /// Reads a KeePass 1 or KeePass 2 XML key file.
        /// </summary>
        /// <param name="data">The UTF-8 bytes of the key-file document.</param>
        /// <returns>The credential, which the caller is responsible for disposing.</returns>
        /// <exception cref="KdbxFormatException">
        /// The document is over 64 KiB, is not a <c>KeyFile</c> document, has no
        /// <c>Key/Data</c> element, carries data that is not Base64 or hexadecimal,
        /// does not decode to 32 bytes, or is a version 2 file whose four-byte SHA-256
        /// prefix does not match the key.
        /// </exception>
        public static KdbxKeyFileCredential FromXml(ReadOnlySpan<byte> data)
        {
            const int maxKeyFileXmlBytes = 64 * 1024;
            if (data.Length > maxKeyFileXmlBytes)
            {
                throw new KdbxFormatException(KdbxFailureKind.ResourceLimit, "The key-file XML exceeds the configured limit.");
            }

            var document = XDocument.Parse(Encoding.UTF8.GetString(data));
            var root = document.Element("KeyFile")
                ?? throw new KdbxFormatException(
                    KdbxFailureKind.Malformed,
                    "Invalid key-file XML.");
            var version = root.Element("Meta")?.Element("Version")?.Value;
            var element = root.Element("Key")?.Element("Data")
                ?? throw new KdbxFormatException(
                    KdbxFailureKind.Malformed,
                    "Key-file data is required.");
            byte[] key;
            try
            {
                key = version == "2.0"
                    ? Convert.FromHexString(
                        string.Concat(element.Value.Where(character => !char.IsWhiteSpace(character))))
                    : Convert.FromBase64String(element.Value);
            }
            catch (FormatException exception)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, exception.Message);
            }

            KdbxMemoryTestHooks.TrackSensitiveBuffer(key);
            try
            {
                if (key.Length != 32)
                {
                    throw new KdbxFormatException(
                        KdbxFailureKind.Malformed,
                        "Key-file data must contain 32 bytes.");
                }

                if (version == "2.0")
                {
                    var hash = element.Attribute("Hash")?.Value
                        ?? throw new KdbxFormatException(
                            KdbxFailureKind.Malformed,
                            "Key-file v2 hash is required.");
                    var expected = Convert.ToHexString(SHA256.HashData(key).AsSpan(0, 4));
                    if (!string.Equals(hash, expected, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new KdbxFormatException(
                            KdbxFailureKind.Malformed,
                            "Key-file v2 hash validation failed.");
                    }
                }

                return new KdbxKeyFileCredential(key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        /// <summary>
        /// Returns a copy of this key file's 32-byte hashed component.
        /// </summary>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>32 bytes, which the caller is responsible for clearing.</returns>
        /// <exception cref="ObjectDisposedException">This credential has been disposed.</exception>
        public ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult((this.component ?? throw new ObjectDisposedException(nameof(KdbxKeyFileCredential))).ToArray());
        }

        /// <summary>
        /// Clears the component. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            if (this.component is null)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(this.component);
            this.component = null;
        }

        private static bool TryDecodeHex(ReadOnlySpan<byte> value, out byte[] result)
        {
            result = new byte[32];
            for (var index = 0; index < result.Length; index++)
            {
                if (!byte.TryParse(Encoding.ASCII.GetString(value.Slice(index * 2, 2)), System.Globalization.NumberStyles.AllowHexSpecifier, null, out result[index]))
                {
                    result = [];
                    return false;
                }
            }

            return true;
        }
    }
}
