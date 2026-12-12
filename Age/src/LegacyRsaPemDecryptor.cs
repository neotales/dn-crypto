using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// Reads the encrypted PEM RSA private keys that OpenSSL and older ssh-keygen
    /// builds write, the <c>Proc-Type: 4,ENCRYPTED</c> form RFC 1423 defines.
    /// </summary>
    /// <remarks>
    /// The ciphers are DES, Triple DES and AES under an MD5 key derivation, and none of
    /// the three is one this repository would choose. They are here because the file on
    /// disk already names them: a private key written years ago by another tool is not
    /// a format this package declines to read on principle, it is a file the holder
    /// needs. Nothing here selects any of them for a new operation.
    /// </remarks>
    internal static class LegacyRsaPemDecryptor
    {
        private const string RsaLabel = "RSA PRIVATE KEY";

        /// <summary>
        /// Decrypts an encrypted PEM RSA private key and imports it.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <param name="passphrase">The passphrase bytes.</param>
        /// <returns>The imported RSA key, which the caller owns and disposes.</returns>
        /// <exception cref="FormatException">The PEM block or its headers are malformed.</exception>
        /// <exception cref="NotSupportedException">The named cipher is not one this package reads.</exception>
        /// <exception cref="CryptographicException">
        /// The passphrase is wrong, or the plaintext is not an RSA private key.
        /// </exception>
        internal static RSA Decrypt(string pem, ReadOnlySpan<byte> passphrase)
        {
            if (!pem.Contains("-----BEGIN " + RsaLabel + "-----", StringComparison.Ordinal))
                throw new FormatException("The PEM block is not an RSA private key.");

            var headers = ReadHeaders(pem, passphrase);
            if (!headers.encrypted)
                throw new FormatException("The RSA private key is not encrypted.");

            var ciphertext = ReadCiphertext(pem);
            byte[]? plaintext = null;
            try
            {
                plaintext = headers.cipher switch
                {
                    "DES-CBC" => TransformDes(ciphertext, headers.key, headers.iv),
                    "DES-EDE3-CBC" => TransformTripleDes(ciphertext, headers.key, headers.iv),
                    "AES-128-CBC" => TransformAes(ciphertext, headers.key, headers.iv, 16),
                    "AES-192-CBC" => TransformAes(ciphertext, headers.key, headers.iv, 24),
                    "AES-256-CBC" => TransformAes(ciphertext, headers.key, headers.iv, 32),
                    _ => throw new NotSupportedException(
                        "The encrypted RSA private key cipher is not supported."),
                };

                var rsa = RSA.Create();
                try
                {
                    rsa.ImportRSAPrivateKey(plaintext, out var bytesRead);
                    if (bytesRead != plaintext.Length)
                        throw new CryptographicException("The RSA private key contains trailing data.");

                    return rsa;
                }
                catch
                {
                    rsa.Dispose();
                    throw;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ciphertext);
                CryptographicOperations.ZeroMemory(headers.key);
                CryptographicOperations.ZeroMemory(headers.iv);
                if (plaintext is not null)
                    CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        private static (bool encrypted, string cipher, byte[] key, byte[] iv) ReadHeaders(
            string pem,
            ReadOnlySpan<byte> passphrase)
        {
            var begin = "-----BEGIN " + RsaLabel + "-----";
            var end = "-----END " + RsaLabel + "-----";
            var beginIndex = pem.IndexOf(begin, StringComparison.Ordinal);
            var endIndex = pem.IndexOf(end, StringComparison.Ordinal);
            if (beginIndex < 0 || endIndex < beginIndex)
                throw new FormatException("The RSA PEM block is missing.");

            var headerText = pem[(beginIndex + begin.Length)..endIndex];
            var encrypted = false;
            string? cipher = null;
            byte[]? iv = null;
            foreach (var rawLine in headerText.Split('\n'))
            {
                var line = rawLine.Trim('\r', ' ', '\t');
                if (line.Length == 0)
                    continue;

                if (line.StartsWith("Proc-Type:", StringComparison.OrdinalIgnoreCase))
                {
                    encrypted = line.Contains("ENCRYPTED", StringComparison.OrdinalIgnoreCase);
                    continue;
                }

                if (!line.StartsWith("DEK-info:", StringComparison.OrdinalIgnoreCase))
                    continue;

                var value = line["DEK-info:".Length..].Trim();
                var parts = value.Split(',', 2, StringSplitOptions.TrimEntries);
                if (parts.Length != 2)
                    throw new FormatException("The RSA DEK-info header is invalid.");

                cipher = parts[0].ToUpperInvariant();
                iv = Convert.FromHexString(parts[1]);
            }

            if (!encrypted || cipher is null || iv is null)
                throw new FormatException("The encrypted RSA private key headers are incomplete.");

            var keyLength = cipher switch
            {
                "DES-CBC" => 8,
                "DES-EDE3-CBC" => 24,
                "AES-128-CBC" => 16,
                "AES-192-CBC" => 24,
                "AES-256-CBC" => 32,
                _ => throw new NotSupportedException(
                    "The encrypted RSA private key cipher is not supported."),
            };
            var ivLength = cipher.StartsWith("AES-", StringComparison.Ordinal) ? 16 : 8;
            if (iv.Length != ivLength)
                throw new FormatException("The RSA DEK-info IV length is invalid.");

            return (true, cipher, DeriveKey(passphrase, iv, keyLength), iv);
        }

        private static byte[] ReadCiphertext(string pem)
        {
            var begin = "-----BEGIN " + RsaLabel + "-----";
            var end = "-----END " + RsaLabel + "-----";
            var beginIndex = pem.IndexOf(begin, StringComparison.Ordinal);
            var endIndex = pem.IndexOf(end, StringComparison.Ordinal);
            if (beginIndex < 0 || endIndex < beginIndex)
                throw new FormatException("The RSA PEM block is missing.");

            var body = pem[(beginIndex + begin.Length)..endIndex];
            var lines = body.Split('\n');
            var dataStart = 0;
            while (dataStart < lines.Length)
            {
                var line = lines[dataStart].Trim('\r', ' ', '\t');
                if (line.Length > 0 && line.IndexOf(':') < 0)
                    break;

                dataStart++;
            }

            if (dataStart == lines.Length)
                throw new FormatException("The encrypted RSA private key headers are missing.");

            var encoded = string.Concat(lines[dataStart..])
                .Where(static value => !char.IsWhiteSpace(value))
                .ToArray();
            try
            {
                return Convert.FromBase64String(new string(encoded));
            }
            catch (FormatException)
            {
                throw new FormatException("The encrypted RSA private key payload is invalid.");
            }
        }

        private static byte[] DeriveKey(
            ReadOnlySpan<byte> passphrase,
            ReadOnlySpan<byte> iv,
            int length)
        {
            // RFC 1423 uses the MD5-based EVP_BytesToKey derivation. The
            // non-AES ciphers are retained only for importing legacy key files.
            var result = new byte[length];
            var previous = Array.Empty<byte>();
            var salt = iv[..8];
            var offset = 0;
            while (offset < length)
            {
                var input = new byte[previous.Length + passphrase.Length + salt.Length];
                previous.CopyTo(input, 0);
                passphrase.CopyTo(input.AsSpan(previous.Length));
                salt.CopyTo(input.AsSpan(previous.Length + passphrase.Length));
                var digest = MD5.HashData(input);
                CryptographicOperations.ZeroMemory(input);
                var count = Math.Min(digest.Length, length - offset);
                digest.AsSpan(0, count).CopyTo(result.AsSpan(offset, count));
                offset += count;
                if (previous.Length > 0)
                    CryptographicOperations.ZeroMemory(previous);
                previous = digest;
            }

            if (previous.Length > 0)
                CryptographicOperations.ZeroMemory(previous);
            return result;
        }

        private static byte[] TransformDes(byte[] ciphertext, byte[] key, byte[] iv)
        {
            using var des = DES.Create();
            des.Mode = CipherMode.CBC;
            des.Padding = PaddingMode.PKCS7;
            des.Key = key;
            des.IV = iv;
            using var transform = des.CreateDecryptor();
            return transform.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        private static byte[] TransformTripleDes(byte[] ciphertext, byte[] key, byte[] iv)
        {
            using var des = TripleDES.Create();
            des.Mode = CipherMode.CBC;
            des.Padding = PaddingMode.PKCS7;
            des.Key = key;
            des.IV = iv;
            using var transform = des.CreateDecryptor();
            return transform.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        private static byte[] TransformAes(
            byte[] ciphertext,
            byte[] key,
            byte[] iv,
            int expectedKeyLength)
        {
            if (key.Length != expectedKeyLength)
                throw new FormatException("The RSA DEK-info key length is invalid.");

            return AesCbc.Decrypt(ciphertext, key, iv, PaddingMode.PKCS7);
        }
    }
}
