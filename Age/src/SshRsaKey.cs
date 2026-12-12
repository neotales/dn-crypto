using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Provides helpers for importing and exporting SSH RSA public keys.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// using var rsa = RSA.Create(2048);
    /// var publicKey = SshRsaKey.ExportPublicKey(rsa);
    /// Console.WriteLine(publicKey.StartsWith("ssh-rsa ", StringComparison.Ordinal));
    /// </code>
    /// </example>
    /// </remarks>
    public static class SshRsaKey
    {
        /// <summary>
        /// Exports an RSA key as an OpenSSH authorized_keys public key.
        /// </summary>
        /// <param name="rsa">The RSA key.</param>
        /// <returns>The OpenSSH public key text.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var rsa = RSA.Create(2048);
        /// var publicKey = SshRsaKey.ExportPublicKey(rsa);
        /// Console.WriteLine(publicKey.StartsWith("ssh-rsa ", StringComparison.Ordinal));
        /// </code>
        /// </example>
        /// </remarks>
        public static string ExportPublicKey(RSA rsa)
        {
            ArgumentNullException.ThrowIfNull(rsa);
            var parameters = rsa.ExportParameters(false);
            var wire = BuildWireKey(parameters);
            return "ssh-rsa " + Convert.ToBase64String(wire);
        }

        /// <summary>
        /// Parses an <c>ssh-rsa</c> authorized-keys line and validates the parameters
        /// it carries.
        /// </summary>
        /// <param name="authorizedKey">The public key text.</param>
        /// <returns>The RSA parameters and the SSH wire encoding of them.</returns>
        /// <exception cref="FormatException">The line or the parameters are invalid.</exception>
        /// <exception cref="CryptographicException">The key is smaller than 2048 bits.</exception>
        internal static (RSAParameters parameters, byte[] wireKey) ParsePublicKey(
            string authorizedKey)
        {
            ArgumentNullException.ThrowIfNull(authorizedKey);
            var text = authorizedKey.AsSpan().Trim();
            var firstSeparator = text.IndexOfAny(' ', '\t');
            if (firstSeparator <= 0)
                throw new FormatException("The SSH RSA public key is invalid.");

            var declaredType = text[..firstSeparator];
            if (!declaredType.SequenceEqual("ssh-rsa"))
                throw new FormatException("The SSH public key is not ssh-rsa.");

            var remainder = text[(firstSeparator + 1)..].TrimStart();
            var secondSeparator = remainder.IndexOfAny(' ', '\t');
            var encoded = (secondSeparator < 0 ? remainder : remainder[..secondSeparator]).ToString();
            if (encoded.Length == 0)
                throw new FormatException("The SSH RSA public key is missing.");

            var wire = Convert.FromBase64String(encoded);
            try
            {
                var reader = new SshWireReader(wire);
                var type = Encoding.ASCII.GetString(reader.ReadString());
                if (!string.Equals(type, "ssh-rsa", StringComparison.Ordinal))
                    throw new FormatException("The SSH public key is not ssh-rsa.");

                var exponent = reader.ReadMpint();
                var modulus = reader.ReadMpint();
                if (!reader.IsComplete)
                    throw new FormatException("The SSH RSA public key contains trailing data.");

                var parameters = new RSAParameters
                {
                    Exponent = exponent,
                    Modulus = modulus,
                };
                ValidatePublicParameters(parameters);
                return (parameters, BuildWireKey(parameters));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wire);
            }
        }

        /// <summary>
        /// Parses an unencrypted OpenSSH RSA private key.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <returns>The RSA private key parameters.</returns>
        /// <exception cref="FormatException">The container or the key is malformed.</exception>
        /// <exception cref="NotSupportedException">The container is encrypted, or holds another key type.</exception>
        /// <exception cref="CryptographicException">The key is smaller than 2048 bits.</exception>
        internal static RSAParameters ParsePrivateKey(string pem)
        {
            var file = OpenSshPrivateKeyFile.ParseUnencrypted(pem);
            return ParsePrivateBlock(file.PrivateKey);
        }

        /// <summary>
        /// Parses a passphrase-protected OpenSSH RSA private key.
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <param name="passphrase">The passphrase bytes.</param>
        /// <returns>The RSA private key parameters.</returns>
        /// <exception cref="FormatException">The container or the key is malformed.</exception>
        /// <exception cref="NotSupportedException">
        /// The container names a cipher, KDF or key type this package does not read.
        /// </exception>
        /// <exception cref="CryptographicException">The passphrase is wrong, or the key is too small.</exception>
        internal static RSAParameters ParsePrivateKey(
            string pem,
            ReadOnlySpan<byte> passphrase)
        {
            var file = OpenSshPrivateKeyFile.Parse(pem);
            var privateBlob = OpenSshPrivateKeyDecryptor.Decrypt(file, passphrase);
            return ParsePrivateBlock(privateBlob);
        }

        /// <summary>
        /// Refuses an RSA key below the 2048 bit floor the age specification places on
        /// the <c>ssh-rsa</c> stanza.
        /// </summary>
        /// <param name="parameters">The key parameters.</param>
        /// <exception cref="CryptographicException">The modulus is shorter than 2048 bits.</exception>
        internal static void ValidateKeySize(RSAParameters parameters)
        {
            if (GetModulusBitLength(parameters) < 2048)
                throw new CryptographicException("RSA SSH keys must be at least 2048 bits.");
        }

        /// <summary>
        /// Computes the bit length of an RSA modulus, ignoring the leading zero byte the
        /// SSH multiple precision encoding adds for a positive value.
        /// </summary>
        /// <param name="parameters">The key parameters.</param>
        /// <returns>The modulus length in bits, or zero for a zero modulus.</returns>
        internal static int GetModulusBitLength(RSAParameters parameters)
        {
            var modulus = Normalize(parameters.Modulus);
            var value = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
            if (value.IsZero)
                return 0;

            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var leading = 0;
            while (leading < bytes.Length && bytes[leading] == 0)
                leading++;

            return ((bytes.Length - leading - 1) * 8) + BitLengthOfByte(bytes[leading]);
        }

        /// <summary>
        /// Validates an RSA public key before it is used: a positive modulus, an odd
        /// exponent of at least three and at most 24 bits, a modulus no larger than
        /// 16384 bits, and the 2048 bit floor.
        /// </summary>
        /// <param name="parameters">The key parameters.</param>
        /// <exception cref="FormatException">The exponent or the modulus is not usable.</exception>
        /// <exception cref="CryptographicException">The modulus is out of range.</exception>
        internal static void ValidatePublicParameters(RSAParameters parameters)
        {
            var modulus = Normalize(parameters.Modulus);
            var exponent = Normalize(parameters.Exponent);
            var modulusValue = new BigInteger(modulus, isUnsigned: true, isBigEndian: true);
            var exponentValue = new BigInteger(exponent, isUnsigned: true, isBigEndian: true);
            if (GetModulusBitLength(parameters) > 16384)
                throw new CryptographicException("RSA SSH public modulus exceeds 16384 bits.");

            if (modulusValue.Sign <= 0 || exponentValue < new BigInteger(3) ||
                exponentValue.IsEven || GetBitLength(exponentValue) > 24)
            {
                throw new FormatException("The SSH RSA public key parameters are invalid.");
            }

            ValidateKeySize(parameters);
        }

        /// <summary>
        /// Copies every component of an <see cref="RSAParameters"/>, so a caller can
        /// hand a key to a recipient without sharing the arrays it already holds.
        /// </summary>
        /// <param name="parameters">The parameters to copy.</param>
        /// <returns>A copy, with every present component duplicated.</returns>
        internal static RSAParameters CloneParameters(RSAParameters parameters)
        {
            return new RSAParameters
            {
                D = Clone(parameters.D),
                DP = Clone(parameters.DP),
                DQ = Clone(parameters.DQ),
                Exponent = Clone(parameters.Exponent),
                InverseQ = Clone(parameters.InverseQ),
                Modulus = Clone(parameters.Modulus),
                P = Clone(parameters.P),
                Q = Clone(parameters.Q),
            };
        }

        /// <summary>
        /// Builds the SSH wire encoding of an RSA public key: the type string, the
        /// exponent and the modulus, each as a multiple precision integer.
        /// </summary>
        /// <param name="parameters">The RSA parameters.</param>
        /// <returns>The wire encoding.</returns>
        /// <exception cref="ArgumentException">The exponent or the modulus is absent.</exception>
        internal static byte[] BuildWireKey(RSAParameters parameters)
        {
            var exponent = parameters.Exponent ?? throw new ArgumentException("RSA exponent is missing.", nameof(parameters));
            var modulus = parameters.Modulus ?? throw new ArgumentException("RSA modulus is missing.", nameof(parameters));

            using var stream = new MemoryStream();
            WriteString(stream, Encoding.ASCII.GetBytes("ssh-rsa"));
            WriteMpint(stream, exponent);
            WriteMpint(stream, modulus);
            return stream.ToArray();
        }

        /// <summary>
        /// Writes a length prefixed byte string in the SSH wire encoding.
        /// </summary>
        /// <param name="stream">The destination stream.</param>
        /// <param name="value">The bytes to write.</param>
        internal static void WriteString(Stream stream, ReadOnlySpan<byte> value)
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(length, (uint)value.Length);
            stream.Write(length);
            stream.Write(value);
        }

        private static RSAParameters ParsePrivateBlock(byte[] privateBlob)
        {
            try
            {
                var reader = new OpenSshReader(privateBlob);
                var check1 = reader.ReadUInt32();
                var check2 = reader.ReadUInt32();
                if (check1 != check2)
                    throw new FormatException("The OpenSSH private key check values do not match.");

                var type = reader.ReadUtf8String();
                if (!string.Equals(type, "ssh-rsa", StringComparison.Ordinal))
                    throw new FormatException("The OpenSSH private key is not ssh-rsa.");

                var parameters = new RSAParameters
                {
                    Modulus = reader.ReadMpint(),
                    Exponent = reader.ReadMpint(),
                    D = reader.ReadMpint(),
                    InverseQ = reader.ReadMpint(),
                    P = reader.ReadMpint(),
                    Q = reader.ReadMpint(),
                };
                _ = reader.ReadUtf8String();
                OpenSshPrivateKeyPadding.Validate(reader.Remaining);
                return NormalizePrivateParameters(parameters);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateBlob);
            }
        }

        private static RSAParameters NormalizePrivateParameters(RSAParameters parameters)
        {
            var modulus = ToBigInteger(parameters.Modulus);
            var exponent = ToBigInteger(parameters.Exponent);
            var d = ToBigInteger(parameters.D);
            var p = ToBigInteger(parameters.P);
            var q = ToBigInteger(parameters.Q);
            var inverseQ = ToBigInteger(parameters.InverseQ);
            if (GetModulusBitLength(parameters) > 16384)
                throw new CryptographicException("RSA SSH private modulus exceeds 16384 bits.");

            if ((p > BigInteger.One && GetBitLength(p) > 8192) ||
                (q > BigInteger.One && GetBitLength(q) > 8192))
                throw new CryptographicException("RSA SSH private prime exceeds 8192 bits.");

            if (modulus.Sign <= 0 || exponent < new BigInteger(3) || exponent.IsEven ||
                d <= BigInteger.Zero || p <= BigInteger.One || q <= BigInteger.One ||
                p * q != modulus)
            {
                throw new FormatException("The OpenSSH RSA private key is invalid.");
            }

            if (GetModulusBitLength(parameters) < 2048)
                throw new CryptographicException("RSA SSH keys must be at least 2048 bits.");

            var expectedInverseQ = InverseModulo(q, p);
            if (expectedInverseQ != inverseQ)
                throw new FormatException("The OpenSSH RSA private key inverse is invalid.");

            var pBytes = parameters.P ?? throw new FormatException("The OpenSSH RSA private key is missing P.");
            var qBytes = parameters.Q ?? throw new FormatException("The OpenSSH RSA private key is missing Q.");
            var normalized = new RSAParameters
            {
                Modulus = parameters.Modulus,
                Exponent = parameters.Exponent,
                D = parameters.D,
                P = pBytes,
                Q = qBytes,
                DP = BigIntegerToBytes(d % (p - 1), pBytes.Length),
                DQ = BigIntegerToBytes(d % (q - 1), qBytes.Length),
                InverseQ = parameters.InverseQ,
            };
            using var rsa = RSA.Create();
            rsa.ImportParameters(normalized);
            return rsa.ExportParameters(true);
        }

        private static BigInteger ToBigInteger(byte[]? value)
        {
            if (value is null || value.Length == 0)
                throw new FormatException("The OpenSSH RSA private key is missing a value.");

            return new BigInteger(value, isUnsigned: true, isBigEndian: true);
        }

        private static BigInteger InverseModulo(BigInteger value, BigInteger modulus)
        {
            var remainder = modulus;
            var quotient = value;
            var coefficient = BigInteger.Zero;
            var inverseCoefficient = BigInteger.One;
            while (quotient != BigInteger.Zero)
            {
                var division = remainder / quotient;
                (remainder, quotient) = (quotient, remainder - (division * quotient));
                (coefficient, inverseCoefficient) =
                    (inverseCoefficient, coefficient - (division * inverseCoefficient));
            }

            if (remainder != BigInteger.One)
                throw new FormatException("The OpenSSH RSA private key factors are invalid.");

            coefficient %= modulus;
            if (coefficient.Sign < 0)
                coefficient += modulus;
            return coefficient;
        }

        private static byte[] BigIntegerToBytes(BigInteger value, int length)
        {
            var result = new byte[length];
            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var count = Math.Min(length, bytes.Length);
            bytes.AsSpan(bytes.Length - count).CopyTo(result.AsSpan(length - count));
            CryptographicOperations.ZeroMemory(bytes);
            return result;
        }

        private static byte[]? Clone(byte[]? value)
        {
            return value?.ToArray();
        }

        private static byte[] Normalize(byte[]? value)
        {
            if (value is null || value.Length == 0)
                throw new FormatException("The SSH RSA key is missing a value.");

            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
                start++;
            return value[start..];
        }

        private static int GetBitLength(BigInteger value)
        {
            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var leading = 0;
            while (leading < bytes.Length && bytes[leading] == 0)
                leading++;
            return ((bytes.Length - leading - 1) * 8) + BitLengthOfByte(bytes[leading]);
        }

        private static int BitLengthOfByte(byte value)
        {
            var length = 0;
            while (value != 0)
            {
                length++;
                value >>= 1;
            }

            return length;
        }

        private static void WriteMpint(Stream stream, ReadOnlySpan<byte> value)
        {
            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
                start++;

            var needsSignBitClear = (value[start] & 0x80) != 0;
            if (!needsSignBitClear)
            {
                WriteString(stream, value[start..]);
                return;
            }

            var valueLength = value.Length - start;
            var prefixed = new byte[valueLength + 1];
            prefixed[0] = 0;
            value.Slice(start).CopyTo(prefixed.AsSpan(1));
            WriteString(stream, prefixed);
        }

        /// <summary>
        /// A forward-only reader over the SSH wire encoding of a public key, as a
        /// <c>ref struct</c> so it cannot outlive the buffer it reads.
        /// </summary>
        internal ref struct SshWireReader
        {
            /// <summary>
            /// Initializes a new instance of the <see cref="SshWireReader"/> struct.
            /// </summary>
            /// <param name="data">The bytes to read.</param>
            internal SshWireReader(ReadOnlySpan<byte> data)
            {
                this.data = data;
            }

            private readonly ReadOnlySpan<byte> data;
            private int offset;

            /// <summary>
            /// Gets a value indicating whether every byte has been read.
            /// </summary>
            public readonly bool IsComplete => this.offset == this.data.Length;

            /// <summary>
            /// Reads a length prefixed byte string.
            /// </summary>
            /// <returns>The bytes read.</returns>
            /// <exception cref="FormatException">Fewer bytes remain than the length says.</exception>
            public byte[] ReadString()
            {
                if (this.data.Length - this.offset < 4)
                    throw new FormatException("The SSH key is truncated.");

                var length = checked((int)BinaryPrimitives.ReadUInt32BigEndian(this.data.Slice(this.offset, 4)));
                this.offset += 4;
                if (length < 0 || this.data.Length - this.offset < length)
                    throw new FormatException("The SSH key is truncated.");

                var value = this.data.Slice(this.offset, length).ToArray();
                this.offset += length;
                return value;
            }

            /// <summary>
            /// Reads a multiple precision integer, dropping the leading sign byte SSH
            /// writes and refusing a negative value.
            /// </summary>
            /// <returns>The unsigned magnitude.</returns>
            /// <exception cref="FormatException">The integer is empty or negative.</exception>
            public byte[] ReadMpint()
            {
                var value = this.ReadString();
                if (value.Length == 0)
                    throw new FormatException("The SSH key contains an empty integer.");

                var start = 0;
                if (value[0] == 0)
                {
                    if (value.Length == 1 || (value[1] & 0x80) != 0)
                    {
                        if ((value[0] & 0x80) != 0)
                            throw new FormatException("The SSH key contains a negative integer.");
                    }
                    else
                    {
                        start = 1;
                    }
                }
                else if ((value[0] & 0x80) != 0)
                {
                    throw new FormatException("The SSH key contains a negative integer.");
                }

                var result = value[start..];
                CryptographicOperations.ZeroMemory(value);
                return result;
            }
        }
    }
}
