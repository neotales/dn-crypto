using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// The padding check the OpenSSH private key container specifies: the pad bytes
    /// are 1, 2, 3, and so on, so a truncated or reordered block is caught here
    /// rather than by a parse failure somewhere later.
    /// </summary>
    internal static class OpenSshPrivateKeyPadding
    {
        /// <summary>
        /// Validates the padding block that follows the key material.
        /// </summary>
        /// <param name="padding">The pad bytes, in the order they were read.</param>
        /// <exception cref="FormatException">A pad byte is not its one based position.</exception>
        internal static void Validate(ReadOnlySpan<byte> padding)
        {
            for (var index = 0; index < padding.Length; index++)
            {
                if (padding[index] != (byte)(index + 1))
                    throw new FormatException("The OpenSSH private key padding is invalid.");
            }
        }
    }

    /// <summary>
    /// A parsed <c>openssh-key-v1</c> private key container: the cipher and KDF names
    /// the container declares, and the two blobs, neither of which is decrypted here.
    /// </summary>
    internal sealed class OpenSshPrivateKeyFile
    {
        /// <summary>
        /// Parses the container out of a PEM block without decrypting it.
        /// </summary>
        /// <param name="pem">The PEM text carrying an <c>OPENSSH PRIVATE KEY</c> block.</param>
        /// <returns>The parsed container.</returns>
        /// <exception cref="FormatException">The container is malformed.</exception>
        /// <exception cref="NotSupportedException">The container holds more than one key.</exception>
        internal static OpenSshPrivateKeyFile Parse(string pem)
        {
            ArgumentNullException.ThrowIfNull(pem);
            var keyBytes = Pem.Decode(pem, "OPENSSH PRIVATE KEY");
            byte[]? publicKey = null;
            byte[]? privateKey = null;
            try
            {
                var reader = new OpenSshReader(keyBytes);
                var magic = reader.ReadCString();
                if (!string.Equals(magic, "openssh-key-v1", StringComparison.Ordinal))
                    throw new FormatException("The OpenSSH private key header is invalid.");

                var cipherName = reader.ReadUtf8String();
                var kdfName = reader.ReadUtf8String();
                var kdfOptions = reader.ReadString();
                var keyCount = reader.ReadUInt32();
                if (keyCount != 1)
                    throw new NotSupportedException("Only single-key OpenSSH private keys are supported.");

                publicKey = reader.ReadString();
                privateKey = reader.ReadString();
                if (!reader.IsComplete)
                    throw new FormatException("The OpenSSH private key contains trailing data.");

                return new OpenSshPrivateKeyFile(cipherName, kdfName, kdfOptions, publicKey, privateKey);
            }
            catch
            {
                if (publicKey is not null)
                    CryptographicOperations.ZeroMemory(publicKey);

                if (privateKey is not null)
                    CryptographicOperations.ZeroMemory(privateKey);

                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }

        /// <summary>
        /// Parses a container and refuses it unless the container says it is not
        /// encrypted, so a caller that expects a plaintext key fails rather than
        /// reading ciphertext as key material.
        /// </summary>
        /// <param name="pem">The PEM text carrying an <c>OPENSSH PRIVATE KEY</c> block.</param>
        /// <returns>The parsed container.</returns>
        /// <exception cref="FormatException">The container is malformed.</exception>
        /// <exception cref="NotSupportedException">The container is encrypted.</exception>
        internal static OpenSshPrivateKeyFile ParseUnencrypted(string pem)
        {
            var file = Parse(pem);
            if (!string.Equals(file.CipherName, "none", StringComparison.Ordinal) ||
                !string.Equals(file.KdfName, "none", StringComparison.Ordinal))
            {
                throw new NotSupportedException("The OpenSSH private key is encrypted.");
            }

            if (file.KdfOptions.Length != 0)
                throw new FormatException("An unencrypted OpenSSH private key has KDF options.");

            return file;
        }

        private OpenSshPrivateKeyFile(
            string cipherName,
            string kdfName,
            byte[] kdfOptions,
            byte[] publicKey,
            byte[] privateKey)
        {
            this.CipherName = cipherName;
            this.KdfName = kdfName;
            this.KdfOptions = kdfOptions;
            this.PublicKey = publicKey;
            this.PrivateKey = privateKey;
        }

        /// <summary>
        /// Gets the cipher the container names, for example <c>aes256-ctr</c>.
        /// </summary>
        internal string CipherName
        {
            get;
        }

        /// <summary>
        /// Gets the key derivation function the container names, for example
        /// <c>bcrypt</c>, or <c>none</c>.
        /// </summary>
        internal string KdfName
        {
            get;
        }

        /// <summary>
        /// Gets the opaque KDF options blob, which for bcrypt is the salt and the
        /// round count.
        /// </summary>
        internal byte[] KdfOptions
        {
            get;
        }

        /// <summary>
        /// Gets the wire encoding of the public key, which the container carries in
        /// the clear so a passphrase can be checked before the private key is parsed.
        /// </summary>
        internal byte[] PublicKey
        {
            get;
        }

        /// <summary>
        /// Gets the private key section, which is the cipher's output over the padded
        /// key material.
        /// </summary>
        internal byte[] PrivateKey
        {
            get;
        }
    }

    /// <summary>
    /// A forward-only reader over the SSH wire encoding: 32-bit big-endian lengths,
    /// length prefixed byte strings, and NUL terminated strings.
    /// </summary>
    /// <remarks>
    /// A <c>ref struct</c> so it cannot hold a private key alive on the heap, and so a
    /// compiler error rather than a review catches a field of this type.
    /// </remarks>
    internal ref struct OpenSshReader
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="OpenSshReader"/> struct.
        /// </summary>
        /// <param name="data">The bytes to read.</param>
        internal OpenSshReader(ReadOnlySpan<byte> data)
        {
            this.data = data;
        }

        private readonly ReadOnlySpan<byte> data;
        private int offset;

        /// <summary>
        /// Gets a value indicating whether every byte has been read, which is how a
        /// trailing byte is detected.
        /// </summary>
        internal readonly bool IsComplete => this.offset == this.data.Length;

        /// <summary>
        /// Gets the bytes that have not been read.
        /// </summary>
        internal readonly ReadOnlySpan<byte> Remaining => this.data[this.offset..];

        /// <summary>
        /// Reads a NUL terminated ASCII string.
        /// </summary>
        /// <returns>The string, without its terminator.</returns>
        /// <exception cref="FormatException">The string is not terminated.</exception>
        internal string ReadCString()
        {
            var start = this.offset;
            while (this.offset < this.data.Length && this.data[this.offset] != 0)
                this.offset++;

            if (this.offset >= this.data.Length)
                throw new FormatException("The OpenSSH private key magic is truncated.");

            var value = Encoding.ASCII.GetString(this.data[start..this.offset]);
            this.offset++;
            return value;
        }

        /// <summary>
        /// Reads a 32-bit big-endian integer.
        /// </summary>
        /// <returns>The value read.</returns>
        /// <exception cref="FormatException">Fewer than four bytes remain.</exception>
        internal uint ReadUInt32()
        {
            if (this.data.Length - this.offset < 4)
                throw new FormatException("The OpenSSH private key is truncated.");

            var value = BinaryPrimitives.ReadUInt32BigEndian(this.data.Slice(this.offset, 4));
            this.offset += 4;
            return value;
        }

        /// <summary>
        /// Reads a length prefixed byte string.
        /// </summary>
        /// <returns>The bytes read.</returns>
        /// <exception cref="FormatException">Fewer bytes remain than the length says.</exception>
        internal byte[] ReadString()
        {
            var length = checked((int)this.ReadUInt32());
            if (length < 0 || this.data.Length - this.offset < length)
                throw new FormatException("The OpenSSH private key is truncated.");

            var value = this.data.Slice(this.offset, length).ToArray();
            this.offset += length;
            return value;
        }

        /// <summary>
        /// Reads a multiple precision integer, dropping the leading sign byte SSH
        /// writes so the result is the unsigned magnitude, and refusing a negative one.
        /// </summary>
        /// <returns>The magnitude, without its sign byte.</returns>
        /// <exception cref="FormatException">The integer is empty or negative.</exception>
        internal byte[] ReadMpint()
        {
            var value = this.ReadString();
            if (value.Length == 0)
                throw new FormatException("The OpenSSH private key contains an empty integer.");

            var start = 0;
            if (value[0] == 0)
            {
                if (value.Length == 1 || (value[1] & 0x80) != 0)
                {
                    if ((value[0] & 0x80) != 0)
                        throw new FormatException("The OpenSSH private key contains a negative integer.");
                }
                else
                {
                    start = 1;
                }
            }
            else if ((value[0] & 0x80) != 0)
            {
                throw new FormatException("The OpenSSH private key contains a negative integer.");
            }

            var result = value[start..];
            CryptographicOperations.ZeroMemory(value);
            return result;
        }

        /// <summary>
        /// Reads a length prefixed UTF-8 string.
        /// </summary>
        /// <returns>The string read.</returns>
        internal string ReadUtf8String()
        {
            return Encoding.UTF8.GetString(this.ReadString());
        }
    }
}
