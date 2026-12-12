using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass
{

    /// <summary>
    /// One entry in a KDBX variant dictionary: a one-byte variant type and the bytes
    /// it carries.
    /// </summary>
    /// <param name="Type">
    /// The variant type: <c>0x04</c> for a 32-bit integer, <c>0x05</c> for a 64-bit
    /// integer, <c>0x08</c> for <see langword="bool"/>, <c>0x42</c> for a byte array
    /// and <c>0x44</c> for text.
    /// </param>
    /// <param name="Data">The bytes, in the little-endian order the type implies.</param>
    public sealed record KdbxVariantValue(byte Type, byte[] Data);

    /// <summary>
    /// The KDBX variant dictionary: the typed key and parameter store the KDBX 4
    /// header uses for its key derivation function.
    /// </summary>
    /// <remarks>
    /// A dictionary rather than a fixed structure, because the KDF a file names
    /// brings its own parameters with it. AES-KDF brings a seed and a round count;
    /// Argon2 brings a salt, an iteration count, a memory cost, a degree of
    /// parallelism and a version. The dictionary is the container both fit into, and
    /// a reader that does not implement a KDF can still report what it asked for.
    /// </remarks>
    public sealed class KdbxVariantDictionary : Dictionary<string, KdbxVariantValue>
    {
        /// <summary>
        /// Gets the version this library writes and the only one it reads: 0x0100.
        /// </summary>
        public const ushort Version = 0x0100;

        /// <summary>
        /// Reads a variant dictionary.
        /// </summary>
        /// <param name="data">The serialised dictionary, including its two-byte version.</param>
        /// <param name="options">The limits the field lengths are checked against.</param>
        /// <returns>The dictionary that was read.</returns>
        /// <exception cref="KdbxFormatException">
        /// The version is not <see cref="Version"/>, a length is negative or beyond
        /// <see cref="KdbxReadOptions.MaxHeaderBytes"/>, a key is empty or repeated,
        /// the terminator is missing, or data follows the terminator.
        /// </exception>
        public static KdbxVariantDictionary Read(ReadOnlySpan<byte> data, KdbxReadOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            if (data.Length < 3 || BinaryPrimitives.ReadUInt16LittleEndian(data) != Version)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX variant dictionary version.");
            }

            var dictionary = new KdbxVariantDictionary();
            var offset = 2;
            byte[]? pending = null;
            try
            {
                while (true)
                {
                    if (offset == data.Length)
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX variant dictionary has no terminator.");

                    var type = data[offset++];
                    if (type == 0)
                    {
                        if (offset != data.Length)
                            throw new KdbxFormatException(KdbxFailureKind.Malformed, "Data follows the KDBX variant dictionary terminator.");
                        return dictionary;
                    }

                    var name = ReadValue(data, ref offset, options.MaxHeaderBytes);
                    pending = ReadValue(data, ref offset, options.MaxHeaderBytes);
                    var key = Encoding.UTF8.GetString(name);
                    if (key is "K" or "A")
                        KdbxMemoryTestHooks.TrackSensitiveBuffer(pending);
                    if (key.Length == 0 || !dictionary.TryAdd(key, new KdbxVariantValue(type, pending)))
                        throw new KdbxFormatException(KdbxFailureKind.Malformed, "The KDBX variant dictionary contains an invalid key.");
                    pending = null;
                }
            }
            catch
            {
                if (pending is not null)
                    CryptographicOperations.ZeroMemory(pending);
                foreach (var entry in dictionary.Values)
                    CryptographicOperations.ZeroMemory(entry.Data);
                throw;
            }
        }

        /// <summary>
        /// Serialises this dictionary.
        /// </summary>
        /// <returns>
        /// The bytes to write into a header, including the version and the
        /// terminator.
        /// </returns>
        /// <exception cref="InvalidOperationException">
        /// An entry has an empty key or the terminator type <c>0</c>, neither of
        /// which can be written.
        /// </exception>
        public byte[] Write()
        {
            var length = 3;
            foreach (var entry in this)
                length = checked(length + 9 + Encoding.UTF8.GetByteCount(entry.Key) + entry.Value.Data.Length);
            using var stream = new MemoryStream(length);
            try
            {
                Span<byte> version = stackalloc byte[2];
                BinaryPrimitives.WriteUInt16LittleEndian(version, Version);
                stream.Write(version);
                foreach (var entry in this)
                {
                    if (entry.Key.Length == 0 || entry.Value.Type == 0)
                        throw new InvalidOperationException("Invalid variant dictionary entry.");
                    stream.WriteByte(entry.Value.Type);
                    WriteValue(stream, Encoding.UTF8.GetBytes(entry.Key));
                    WriteValue(stream, entry.Value.Data);
                }

                stream.WriteByte(0);
                return stream.ToArray();
            }
            finally
            {
                if (stream.TryGetBuffer(out var buffer))
                    CryptographicOperations.ZeroMemory(buffer.AsSpan());
            }
        }

        private static byte[] ReadValue(ReadOnlySpan<byte> data, ref int offset, int maximum)
        {
            if (offset > data.Length - 4)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Truncated KDBX variant dictionary value.");
            }

            var length = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4));
            offset += 4;
            if (length < 0 || length > maximum || offset > data.Length - length)
            {
                throw new KdbxFormatException(KdbxFailureKind.Malformed, "Invalid KDBX variant dictionary value length.");
            }

            var value = data.Slice(offset, length).ToArray();
            offset += length;
            return value;
        }

        private static void WriteValue(Stream stream, ReadOnlySpan<byte> value)
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, value.Length);
            stream.Write(length);
            stream.Write(value);
        }
    }
}
