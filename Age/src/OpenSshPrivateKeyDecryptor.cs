using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// Decrypts the private key section of an <c>openssh-key-v1</c> container that
    /// declares the bcrypt KDF and one of the two AES ciphers OpenSSH writes.
    /// </summary>
    /// <remarks>
    /// The round count is in the container, so it is attacker controlled. It is
    /// compared against a ceiling before the derivation runs, because bcrypt PBKDF is
    /// deliberately slow and an unbounded round count is a denial of service.
    /// </remarks>
    internal static class OpenSshPrivateKeyDecryptor
    {
        private const int MaximumRounds = 1 << 11;
        private const int DerivedKeyLength = 32 + 16;

        /// <summary>
        /// Derives the key from the passphrase and decrypts the private key section in
        /// place.
        /// </summary>
        /// <param name="file">The parsed container.</param>
        /// <param name="passphrase">The passphrase bytes.</param>
        /// <returns>The container's private key section, decrypted.</returns>
        /// <exception cref="CryptographicException">
        /// The container is not encrypted, or the round count exceeds the ceiling.
        /// </exception>
        /// <exception cref="NotSupportedException">
        /// The container names a KDF or cipher this package does not read.
        /// </exception>
        /// <exception cref="FormatException">The container is truncated.</exception>
        internal static byte[] Decrypt(
            OpenSshPrivateKeyFile file,
            ReadOnlySpan<byte> passphrase)
        {
            if (string.Equals(file.CipherName, "none", StringComparison.Ordinal) ||
                string.Equals(file.KdfName, "none", StringComparison.Ordinal))
            {
                throw new CryptographicException("The OpenSSH private key is not encrypted.");
            }

            if (!string.Equals(file.KdfName, "bcrypt", StringComparison.Ordinal))
                throw new NotSupportedException("The OpenSSH private key uses an unsupported KDF.");

            var (salt, rounds) = ParseKdfOptions(file.KdfOptions);
            if (rounds > MaximumRounds)
            {
                throw new CryptographicException(
                    $"The OpenSSH bcrypt KDF round count exceeds {MaximumRounds}.");
            }

            var derived = OpenSshBcryptPbkdf.DeriveKey(
                passphrase,
                salt,
                checked((int)rounds),
                DerivedKeyLength);
            try
            {
                var key = derived.AsSpan(0, 32);
                var iv = derived.AsSpan(32, 16);
                switch (file.CipherName)
                {
                    case "aes256-ctr":
                        using (var cipher = new AesCtrStreamCipher(key, iv))
                        {
                            cipher.Transform(file.PrivateKey);
                        }

                        return file.PrivateKey;
                    case "aes256-cbc":
                        if (file.PrivateKey.Length % 16 != 0)
                            throw new FormatException("The encrypted OpenSSH private key is truncated.");

                        var decrypted = AesCbc.Decrypt(
                            file.PrivateKey,
                            key,
                            iv,
                            PaddingMode.None);
                        try
                        {
                            decrypted.CopyTo(file.PrivateKey);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(decrypted);
                        }

                        return file.PrivateKey;
                    default:
                        throw new NotSupportedException(
                            "The OpenSSH private key uses an unsupported cipher.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }

        private static (byte[] salt, uint rounds) ParseKdfOptions(byte[] options)
        {
            var reader = new OpenSshReader(options);
            var salt = reader.ReadString();
            var rounds = reader.ReadUInt32();
            if (!reader.IsComplete)
                throw new FormatException("The OpenSSH KDF options contain trailing data.");

            return (salt, rounds);
        }
    }
}
