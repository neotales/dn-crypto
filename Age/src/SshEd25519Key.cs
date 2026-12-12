using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// Provides helpers for importing and exporting SSH Ed25519 keys for age recipients.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var seed = RandomNumberGenerator.GetBytes(32);
    /// var publicKey = SshEd25519Key.ExportPublicKey(seed);
    /// var recipient = AgeRecipient.FromSshPublicKey(publicKey);
    /// Console.WriteLine(recipient.Kind);
    /// </code>
    /// </example>
    /// </remarks>
    public static class SshEd25519Key
    {
        /// <summary>
        /// Exports an Ed25519 seed as an OpenSSH authorized_keys public key.
        /// </summary>
        /// <param name="seed">The 32-byte Ed25519 private key seed.</param>
        /// <returns>The OpenSSH public key text.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var seed = new byte[32];
        /// var publicKey = SshEd25519Key.ExportPublicKey(seed);
        /// Console.WriteLine(publicKey.StartsWith("ssh-ed25519 ", StringComparison.Ordinal));
        /// </code>
        /// </example>
        /// </remarks>
        public static string ExportPublicKey(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != 32)
                throw new ArgumentException("Ed25519 seeds must be 32 bytes.", nameof(seed));

            var publicKeyArray = new byte[32];
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKeyArray);
            return "ssh-ed25519 " + Convert.ToBase64String(BuildWireKey(publicKeyArray));
        }

        /// <summary>
        /// Parses an <c>ssh-ed25519</c> authorized-keys line and converts the key to
        /// the X25519 form the age stanza needs.
        /// </summary>
        /// <param name="authorizedKey">The public key text.</param>
        /// <returns>The Ed25519 key, its X25519 form, and the SSH wire encoding.</returns>
        /// <exception cref="FormatException">The line is not a valid ssh-ed25519 key.</exception>
        /// <exception cref="ArgumentException">The key has no Montgomery form.</exception>
        internal static (byte[] ed25519PublicKey, byte[] curve25519PublicKey, byte[] wireKey) ParsePublicKey(string authorizedKey)
        {
            var text = authorizedKey.AsSpan().Trim();
            var firstSpace = text.IndexOfAny(' ', '\t');
            if (firstSpace < 0)
                throw new FormatException("The SSH public key is not ssh-ed25519.");

            if (!text[..firstSpace].SequenceEqual("ssh-ed25519"))
                throw new FormatException("The SSH public key is not ssh-ed25519.");

            var remainder = text[(firstSpace + 1)..].TrimStart();
            var secondSpace = remainder.IndexOfAny(' ', '\t');
            var key = (secondSpace < 0 ? remainder : remainder[..secondSpace]).ToString();

            var wire = Convert.FromBase64String(key);
            var reader = new SshRsaKey.SshWireReader(wire);
            var kind = Encoding.ASCII.GetString(reader.ReadString());
            if (!string.Equals(kind, "ssh-ed25519", StringComparison.Ordinal))
                throw new FormatException("The SSH public key is not ssh-ed25519.");

            var publicKey = reader.ReadString();
            if (publicKey.Length != 32 || !reader.IsComplete)
                throw new FormatException("The SSH Ed25519 public key is invalid.");

            return (publicKey, Ed25519Conversion.PublicKeyToX25519(publicKey), wire);
        }

        /// <summary>
        /// Parses an unencrypted OpenSSH Ed25519 private key.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <returns>The seed, the public key, and the SSH wire encoding of it.</returns>
        /// <exception cref="FormatException">The container is malformed.</exception>
        /// <exception cref="NotSupportedException">The container is encrypted, or holds another key type.</exception>
        internal static (byte[] seed, byte[] publicKey, byte[] wireKey) ParsePrivateKey(string pem)
        {
            var file = OpenSshPrivateKeyFile.ParseUnencrypted(pem);
            return ParsePrivateBlock(file.PrivateKey);
        }

        /// <summary>
        /// Parses a passphrase-protected OpenSSH Ed25519 private key.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <param name="passphrase">The passphrase bytes.</param>
        /// <returns>The seed, the public key, and the SSH wire encoding of it.</returns>
        /// <exception cref="FormatException">The container is malformed.</exception>
        /// <exception cref="NotSupportedException">
        /// The container names a cipher, KDF or key type this package does not read.
        /// </exception>
        /// <exception cref="CryptographicException">The passphrase is wrong.</exception>
        internal static (byte[] seed, byte[] publicKey, byte[] wireKey) ParsePrivateKey(
            string pem,
            ReadOnlySpan<byte> passphrase)
        {
            var file = OpenSshPrivateKeyFile.Parse(pem);
            var privateBlob = OpenSshPrivateKeyDecryptor.Decrypt(file, passphrase);
            return ParsePrivateBlock(privateBlob);
        }

        /// <summary>
        /// Builds the SSH wire encoding of an Ed25519 public key: the type string and
        /// the key, each length prefixed.
        /// </summary>
        /// <param name="publicKey">The 32-byte Ed25519 public key.</param>
        /// <returns>The wire encoding.</returns>
        internal static byte[] BuildWireKey(ReadOnlySpan<byte> publicKey)
        {
            using var stream = new MemoryStream();
            SshRsaKey.WriteString(stream, Encoding.ASCII.GetBytes("ssh-ed25519"));
            SshRsaKey.WriteString(stream, publicKey);
            return stream.ToArray();
        }

        private static (byte[] seed, byte[] publicKey, byte[] wireKey) ParsePrivateBlock(
            byte[] privateBlob)
        {
            byte[]? privateKey = null;
            try
            {
                var privateReader = new OpenSshReader(privateBlob);
                var check1 = privateReader.ReadUInt32();
                var check2 = privateReader.ReadUInt32();
                if (check1 != check2)
                    throw new FormatException("The OpenSSH private key check values do not match.");

                var kind = privateReader.ReadUtf8String();
                if (!string.Equals(kind, "ssh-ed25519", StringComparison.Ordinal))
                    throw new FormatException("The OpenSSH private key is not ssh-ed25519.");

                var publicKey = privateReader.ReadString();
                privateKey = privateReader.ReadString();
                _ = privateReader.ReadUtf8String();
                OpenSshPrivateKeyPadding.Validate(privateReader.Remaining);
                if (publicKey.Length != 32 || privateKey.Length != 64)
                    throw new FormatException("The OpenSSH Ed25519 private key is invalid.");

                var seed = privateKey.AsSpan(0, 32).ToArray();
                if (!CryptographicOperations.FixedTimeEquals(publicKey, privateKey.AsSpan(32, 32)))
                {
                    CryptographicOperations.ZeroMemory(seed);
                    throw new FormatException(
                        "The OpenSSH Ed25519 private key public component is invalid.");
                }

                return (seed, publicKey, BuildWireKey(publicKey));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateBlob);
                if (privateKey is not null)
                    CryptographicOperations.ZeroMemory(privateKey);
            }
        }
    }
}
