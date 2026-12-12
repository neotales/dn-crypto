using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// Represents an identity that can decrypt an age encrypted file.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var key = AgeKey.Create();
    /// var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
    /// Console.WriteLine(identity.Kind);
    /// </code>
    /// </example>
    /// </remarks>
    public abstract class AgeIdentity : IDisposable
    {
        /// <summary>
        /// The largest passphrase or private-key payload this library accepts before
        /// copying it into a managed array.
        /// </summary>
        /// <remarks>
        /// No age specification bound exists for a passphrase, so this is the
        /// one-mebibyte ceiling the crypto review chose. A caller that genuinely needs
        /// a larger passphrase has to stream it through its own identity
        /// implementation.
        /// </remarks>
        internal const int MaximumSecretBytes = 1024 * 1024;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeIdentity"/> class.
        /// Initializes an identity implementation.
        /// </summary>
        protected AgeIdentity()
        {
        }

        /// <summary>
        /// Disposes the identity and clears any secret it holds.
        /// </summary>
        /// <remarks>
        /// A derived type that holds key material overrides <see cref="Dispose(bool)"/>
        /// and zeroes the buffers there. Disposing twice is harmless.
        /// </remarks>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Gets the identity kind.
        /// </summary>
        /// <value>The identity kind.</value>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var key = AgeKey.Create();
        /// var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
        /// Console.WriteLine(identity.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public abstract string Kind
        {
            get;
        }

        /// <summary>
        /// Creates a native hybrid, legacy X25519, or plugin identity from its encoding.
        /// </summary>
        /// <param name="privateKey">
        /// The Bech32-encoded identity.
        /// </param>
        /// <returns>The corresponding age identity.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var key = AgeKey.Create();
        /// var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
        /// Console.WriteLine(identity.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeIdentity FromPrivateKey(string privateKey)
        {
            ArgumentNullException.ThrowIfNull(privateKey);
            if (privateKey.StartsWith("AGE-SECRET-KEY-PQ-1", StringComparison.OrdinalIgnoreCase))
                return MlKem768X25519AgeIdentity.FromPrivateKey(privateKey);
            if (privateKey.StartsWith("AGE-PLUGIN-", StringComparison.OrdinalIgnoreCase))
                return new AgePluginIdentity(privateKey);
            var (hrp, bytes) = Bech32.Decode(privateKey);
            if (!string.Equals(hrp, "age-secret-key-", StringComparison.Ordinal) || bytes.Length != 32)
                throw new FormatException("The age private key is invalid.");

            return new X25519AgeIdentity(bytes);
        }

        /// <summary>
        /// Creates an SSH identity from a private key in PEM form.
        /// </summary>
        /// <param name="pem">An unencrypted OpenSSH, PKCS#8, or PKCS#1 private key.</param>
        /// <returns>An SSH Ed25519 or RSA identity.</returns>
        /// <remarks>
        /// ECDSA, DSA, certificate, and security-key identities are not supported.
        /// <example>
        /// <code lang="csharp">
        /// var identity = AgeIdentity.FromSshPrivateKey(openSshPrivateKey);
        /// Console.WriteLine(identity.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeIdentity FromSshPrivateKey(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var label = GetPemLabel(pem);
            return label switch
            {
                "OPENSSH PRIVATE KEY" => FromOpenSshPrivateKey(pem),
                "PRIVATE KEY" => FromPkcs8PrivateKey(pem),
                "RSA PRIVATE KEY" => FromRsaPrivateKeyPem(pem),
                _ => throw new FormatException("The SSH private key format is not supported."),
            };
        }

        /// <summary>
        /// Creates an SSH identity from an encrypted private key and passphrase.
        /// </summary>
        /// <param name="pem">An encrypted OpenSSH or legacy RSA private key.</param>
        /// <param name="passphrase">The UTF-8 passphrase.</param>
        /// <returns>An SSH Ed25519 or RSA identity.</returns>
        /// <remarks>
        /// Encrypted PKCS#8 private keys are not supported.
        /// <example>
        /// <code lang="csharp">
        /// var identity = AgeIdentity.FromSshPrivateKey(encryptedKey, passphrase);
        /// Console.WriteLine(identity.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeIdentity FromSshPrivateKey(string pem, string passphrase)
        {
            ArgumentNullException.ThrowIfNull(pem);
            ArgumentNullException.ThrowIfNull(passphrase);
            ValidatePassphraseLength(passphrase);
            var bytes = Encoding.UTF8.GetBytes(passphrase);
            try
            {
                return FromSshPrivateKey(pem, bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Creates an SSH identity from encrypted private-key bytes and a passphrase.
        /// </summary>
        /// <param name="pem">An encrypted OpenSSH or legacy RSA private key.</param>
        /// <param name="passphrase">The passphrase bytes.</param>
        /// <returns>An SSH Ed25519 or RSA identity.</returns>
        public static AgeIdentity FromSshPrivateKey(string pem, ReadOnlySpan<byte> passphrase)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var label = GetPemLabel(pem);
            return label switch
            {
                "OPENSSH PRIVATE KEY" => FromOpenSshPrivateKey(pem, passphrase),
                "RSA PRIVATE KEY" => FromLegacyRsaPrivateKey(pem, passphrase),
                "PRIVATE KEY" => throw new NotSupportedException(
                    "Encrypted PKCS#8 private keys are not supported."),
                _ => throw new FormatException("The SSH private key format is not supported."),
            };
        }

        /// <summary>
        /// Creates a lazily decrypted SSH identity.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM bytes.</param>
        /// <param name="passphraseCallback">The callback that supplies passphrase bytes.</param>
        /// <returns>An encrypted SSH identity.</returns>
        /// <remarks>
        /// The callback transfers ownership of the array it returns: the identity
        /// clears it after every unwrap, including when unwrapping fails. A caller
        /// that must keep the passphrase returns a copy from the callback.
        /// </remarks>
        public static AgeIdentity FromEncryptedSshPrivateKey(
            string publicKey,
            byte[] encryptedPrivateKey,
            Func<byte[]?> passphraseCallback)
        {
            return new EncryptedSshIdentity(publicKey, encryptedPrivateKey, passphraseCallback);
        }

        /// <summary>
        /// Creates a lazily decrypted SSH identity with a UTF-8 callback.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM text.</param>
        /// <param name="passphraseCallback">The callback that supplies a passphrase.</param>
        /// <returns>An encrypted SSH identity.</returns>
        /// <remarks>
        /// The passphrase text is encoded into bytes and those bytes are cleared after
        /// every unwrap, including when unwrapping fails. The string itself cannot be
        /// cleared by this library.
        /// </remarks>
        public static AgeIdentity FromEncryptedSshPrivateKey(
            string publicKey,
            string encryptedPrivateKey,
            Func<string?> passphraseCallback)
        {
            return new EncryptedSshIdentity(publicKey, encryptedPrivateKey, passphraseCallback);
        }

        /// <summary>
        /// Creates a lazily decrypted SSH identity from PEM text and a byte callback.
        /// </summary>
        /// <param name="publicKey">The SSH public authorized_keys line.</param>
        /// <param name="encryptedPrivateKey">The encrypted private-key PEM text.</param>
        /// <param name="passphraseCallback">The callback that supplies passphrase bytes.</param>
        /// <returns>An encrypted SSH identity.</returns>
        /// <remarks>
        /// The callback transfers ownership of the array it returns: the identity
        /// clears it after every unwrap, including when unwrapping fails. A caller
        /// that must keep the passphrase returns a copy from the callback.
        /// </remarks>
        public static AgeIdentity FromEncryptedSshPrivateKey(
            string publicKey,
            string encryptedPrivateKey,
            Func<byte[]?> passphraseCallback)
        {
            return new EncryptedSshIdentity(publicKey, encryptedPrivateKey, passphraseCallback);
        }

        /// <summary>
        /// Creates an SSH RSA identity from an RSA private key.
        /// </summary>
        /// <param name="rsa">The RSA private key.</param>
        /// <returns>An SSH RSA identity.</returns>
        /// <remarks>
        /// RSA keys used by age identities must be at least 2048 bits.
        /// <example>
        /// <code lang="csharp">
        /// using var rsa = RSA.Create(2048);
        /// var identity = AgeIdentity.FromSshPrivateKey(rsa);
        /// Console.WriteLine(identity.Kind);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeIdentity FromSshPrivateKey(RSA rsa)
        {
            ArgumentNullException.ThrowIfNull(rsa);
            var parameters = rsa.ExportParameters(true);
            SshRsaKey.ValidateKeySize(parameters);
            var publicParameters = new RSAParameters
            {
                Exponent = parameters.Exponent,
                Modulus = parameters.Modulus,
            };
            var wireKey = SshRsaKey.BuildWireKey(publicParameters);
            return new SshRsaAgeIdentity(parameters, wireKey);
        }

        /// <summary>
        /// Creates a passphrase identity using the age scrypt stanza.
        /// </summary>
        /// <param name="passphrase">The UTF-8 passphrase.</param>
        /// <param name="maxWorkFactor">
        /// The maximum scrypt log2 cost accepted during decryption. The default is
        /// 22; values from 1 through 30 are accepted.
        /// </param>
        /// <returns>A scrypt passphrase identity.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="passphrase"/> is null.</exception>
        /// <exception cref="ArgumentException">The passphrase is empty.</exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// The maximum work factor is outside 1 through 30.
        /// </exception>
        /// <remarks>
        /// The ceiling is what keeps a hostile header from buying unbounded CPU: the
        /// work factor in a <c>scrypt</c> stanza is attacker controlled, and this is
        /// the only place the value is bounded before the derivation runs.
        /// </remarks>
        public static AgeIdentity FromPassphrase(
            string passphrase,
            int maxWorkFactor = ScryptAge.DefaultMaxWorkFactor)
        {
            ArgumentNullException.ThrowIfNull(passphrase);
            if (passphrase.Length == 0)
            {
                throw new ArgumentException("The passphrase must not be empty.", nameof(passphrase));
            }

            ValidatePassphraseLength(passphrase);
            ScryptAge.ValidateMaxWorkFactor(maxWorkFactor);
            return new ScryptAgeIdentity(
                Encoding.UTF8.GetBytes(passphrase),
                maxWorkFactor);
        }

        /// <summary>
        /// Creates an identity that uses a file key obtained from a detached header.
        /// </summary>
        /// <param name="fileKey">The 16-byte age file key.</param>
        /// <returns>An identity that returns a copy of the supplied file key.</returns>
        /// <remarks>
        /// The caller is responsible for keeping the file key associated with the
        /// correct age payload.
        /// <example>
        /// <code lang="csharp">
        /// var fileKey = AgeFile.DecryptHeader(header, identities);
        /// var identity = AgeIdentity.FromFileKey(fileKey);
        /// </code>
        /// </example>
        /// </remarks>
        public static AgeIdentity FromFileKey(ReadOnlySpan<byte> fileKey)
        {
            if (fileKey.Length != 16)
            {
                throw new ArgumentException(
                    "An age file key must be 16 bytes.",
                    nameof(fileKey));
            }

            return new InjectedFileKeyIdentity(fileKey.ToArray());
        }

        /// <summary>
        /// Creates an identity that uses a file key obtained from a detached header.
        /// </summary>
        /// <param name="fileKey">The 16-byte age file key.</param>
        /// <returns>An identity that returns a copy of the supplied file key.</returns>
        public static AgeIdentity FromInjectedFileKey(ReadOnlySpan<byte> fileKey)
        {
            return FromFileKey(fileKey);
        }

        /// <summary>
        /// Attempts to unwrap the file key from the supplied recipient stanzas.
        /// </summary>
        /// <param name="stanzas">The recipient stanzas in header order.</param>
        /// <returns>
        /// The unwrapped file key, or <see langword="null"/> when this identity does
        /// not match any stanza.
        /// </returns>
        /// <remarks>
        /// Implementations should ignore stanza types they do not recognize. An
        /// exception indicates a fatal error and stops decryption.
        /// </remarks>
        public abstract byte[]? Unwrap(IReadOnlyList<Stanza> stanzas);

        /// <summary>
        /// Clears any secret held by the identity.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="Dispose()"/>.
        /// </param>
        /// <remarks>
        /// The base implementation does nothing. A derived type that holds key
        /// material overrides this and zeroes its buffers on both paths.
        /// </remarks>
        protected virtual void Dispose(bool disposing)
        {
        }

        private static void ValidatePassphraseLength(string passphrase)
        {
            if (Encoding.UTF8.GetByteCount(passphrase) > MaximumSecretBytes)
            {
                throw new ArgumentException(
                    "The passphrase is too large.",
                    nameof(passphrase));
            }
        }

        private static string GetPemLabel(string pem)
        {
            const string prefix = "-----BEGIN ";
            var begin = pem.IndexOf(prefix, StringComparison.Ordinal);
            if (begin < 0)
                throw new FormatException("The PEM block is missing.");

            var labelStart = begin + prefix.Length;
            var end = pem.IndexOf("-----", labelStart, StringComparison.Ordinal);
            if (end < labelStart)
                throw new FormatException("The PEM label is invalid.");

            var label = pem[labelStart..end].Trim();
            if (label.Length == 0)
                throw new FormatException("The PEM label is invalid.");

            return label;
        }

        private static AgeIdentity FromOpenSshPrivateKey(string pem)
        {
            try
            {
                var ed25519 = SshEd25519Key.ParsePrivateKey(pem);
                return new SshEd25519AgeIdentity(ed25519.seed, ed25519.publicKey, ed25519.wireKey);
            }
            catch (FormatException)
            {
                var rsa = SshRsaKey.ParsePrivateKey(pem);
                var wireKey = SshRsaKey.BuildWireKey(rsa);
                return new SshRsaAgeIdentity(rsa, wireKey);
            }
        }

        private static AgeIdentity FromOpenSshPrivateKey(
            string pem,
            ReadOnlySpan<byte> passphrase)
        {
            try
            {
                var ed25519 = SshEd25519Key.ParsePrivateKey(pem, passphrase);
                return new SshEd25519AgeIdentity(ed25519.seed, ed25519.publicKey, ed25519.wireKey);
            }
            catch (FormatException)
            {
                var rsa = SshRsaKey.ParsePrivateKey(pem, passphrase);
                var wireKey = SshRsaKey.BuildWireKey(rsa);
                return new SshRsaAgeIdentity(rsa, wireKey);
            }
        }

        private static AgeIdentity FromLegacyRsaPrivateKey(
            string pem,
            ReadOnlySpan<byte> passphrase)
        {
            using var rsa = LegacyRsaPemDecryptor.Decrypt(pem, passphrase);
            return FromSshPrivateKey(rsa);
        }

        private static AgeIdentity FromPkcs8PrivateKey(string pem)
        {
            byte[] seed;
            try
            {
                seed = Ed25519PrivateKey.ImportPrivateKeyPem(pem);
            }
            catch (ArgumentException)
            {
                using var rsa = RsaPrivateKey.ImportPkcs8PrivateKeyPem(pem);
                return FromSshPrivateKey(rsa);
            }

            try
            {
                var publicKey = new byte[Ed25519PrivateKey.PrivateKeySeedSizeInBytes];
                DigitalSignature.GeneratePublicKey(
                    DigitalSignatureAlgorithm.Ed25519,
                    seed,
                    publicKey);
                var wireKey = SshEd25519Key.BuildWireKey(publicKey);
                return new SshEd25519AgeIdentity(seed, publicKey, wireKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }

        private static AgeIdentity FromRsaPrivateKeyPem(string pem)
        {
            using var rsa = RsaPrivateKey.ImportPrivateKeyPem(pem);
            return FromSshPrivateKey(rsa);
        }

        private sealed class InjectedFileKeyIdentity : AgeIdentity
        {
            private readonly byte[] fileKey;

            internal InjectedFileKeyIdentity(byte[] fileKey)
            {
                this.fileKey = fileKey;
            }

            public override string Kind => "injected-file-key";

            public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
            {
                return [.. this.fileKey];
            }

            protected override void Dispose(bool disposing)
            {
                CryptographicOperations.ZeroMemory(this.fileKey);
                base.Dispose(disposing);
            }
        }
    }
}
