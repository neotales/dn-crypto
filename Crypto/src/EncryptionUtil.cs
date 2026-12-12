using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Crypto
{
    /// <summary>
    /// Factories for the platform's hash, keyed hash and symmetric algorithms, the
    /// checksum helpers built on them, and the two comparison and buffer helpers the
    /// rest of the package needs.
    /// </summary>
    /// <remarks>
    /// The factories accept a name rather than a type so that an algorithm can be
    /// selected from configuration, a file header or a database column. Every one of
    /// them throws for a name it does not recognise, so an unrecognised value is a
    /// failure rather than a silent fallback to a default.
    /// </remarks>
    public static class EncryptionUtil
    {
        /// <summary>
        /// Gets the encoding used wherever this package does not take one.
        /// </summary>
        /// <remarks>
        /// UTF-8 with no byte order mark, because a byte order mark would be part of the
        /// ciphertext of a value that round trips through text, and because a
        /// non-throwing encoder is wanted on a path that may hold a partial code point.
        /// </remarks>
        public static Encoding DefaultEncoding { get; } = new UTF8Encoding(false);

        /// <summary>
        /// Computes the digest of everything left in a stream.
        /// </summary>
        /// <param name="stream">The stream to digest from its current position.</param>
        /// <param name="name">The hash algorithm to use.</param>
        /// <param name="resetStream">
        /// <see langword="true"/> to seek a seekable stream back to the beginning
        /// afterwards, so the caller can read it again.
        /// </param>
        /// <returns>The digest bytes.</returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="stream"/> is <see langword="null"/>.
        /// </exception>
        public static ReadOnlySpan<byte> ComputeChecksum(this Stream stream, HashAlgorithmName name, bool resetStream)
        {
            ArgumentNullException.ThrowIfNull(stream);

            using (var algo = CreateHashAlgorithm(name))
            {
                var result = algo.ComputeHash(stream);

                if (resetStream && stream.CanSeek)
                    stream.Seek(0, SeekOrigin.Begin);

                return result;
            }
        }

        /// <summary>
        /// Computes the digest of an array, then clears the array.
        /// </summary>
        /// <param name="bytes">The bytes to digest.</param>
        /// <param name="name">The hash algorithm to use.</param>
        /// <returns>The digest bytes.</returns>
        /// <remarks>
        /// The input is cleared on the way out. That is deliberate and it is the reason
        /// this overload is separate from the span and memory ones: a caller digesting
        /// secret material usually wants the plaintext gone afterwards, and forgetting
        /// that is how a plaintext outlives the call that was supposed to protect it.
        /// A caller that still needs the input must copy it before calling.
        /// </remarks>
        public static byte[] ComputeChecksum(this byte[] bytes, HashAlgorithmName name)
        {
            using var algo = CreateHashAlgorithm(name);
            var result = algo.ComputeHash(bytes);
            Array.Clear(bytes, 0, bytes.Length);
            return result;
        }

        /// <summary>
        /// Computes the digest of a span.
        /// </summary>
        /// <param name="bytes">The bytes to digest.</param>
        /// <param name="name">The hash algorithm to use.</param>
        /// <returns>The digest bytes.</returns>
        public static ReadOnlySpan<byte> ComputeChecksum(this ReadOnlySpan<byte> bytes, HashAlgorithmName name)
        {
            using var algo = CreateHashAlgorithm(name);
#if NETSTANDARD2_0 || NETFRAMEWORK
            var array = bytes.ToArray();
            var result = algo.ComputeHash(array);
            Array.Clear(array, 0, array.Length);
            return result;
#else
            var size = algo.HashSize >> 3;
            Span<byte> uiSpan = stackalloc byte[64];
            uiSpan = uiSpan.Slice(0, size);
            if (!algo.TryComputeHash(bytes, uiSpan, out int bytesWritten) || bytesWritten != size)
            {
                throw new CryptographicException();
            }

            return uiSpan.ToArray();
#endif
        }

        /// <summary>
        /// Computes the digest of a memory over an array.
        /// </summary>
        /// <param name="bytes">The bytes to digest.</param>
        /// <param name="name">The hash algorithm to use.</param>
        /// <returns>The digest bytes.</returns>
        /// <exception cref="CryptographicException">
        /// The memory is not backed by an array, which is the case for memory obtained
        /// from a custom memory manager.
        /// </exception>
        public static ReadOnlyMemory<byte> ComputeChecksum(this ReadOnlyMemory<byte> bytes, HashAlgorithmName name)
        {
            if (!MemoryMarshal.TryGetArray(bytes, out ArraySegment<byte> segment) || segment.Array is null)
            {
                throw new CryptographicException("Could not retrieve array segment from memory");
            }

            using var algo = CreateHashAlgorithm(name);
#if NETSTANDARD2_0 || NETFRAMEWORK
            return algo.ComputeHash(segment.Array);
#else
            var size = algo.HashSize >> 3;
            Span<byte> uiSpan = stackalloc byte[64];
            uiSpan = uiSpan.Slice(0, size);
            if (!algo.TryComputeHash(segment.Array, uiSpan, out int bytesWritten) || bytesWritten != size)
            {
                throw new CryptographicException();
            }

            return uiSpan.ToArray();
#endif
        }

        /// <summary>
        /// Creates a symmetric algorithm by name.
        /// </summary>
        /// <param name="symmetricAlgorithm">The algorithm name, compared case insensitively.</param>
        /// <returns>A new algorithm instance the caller disposes.</returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="symmetricAlgorithm"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="SecurityException">
        /// The name is not one this package creates.
        /// </exception>
        public static SymmetricAlgorithm CreateSymmetricAlgorithm(string symmetricAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(symmetricAlgorithm);

            switch (symmetricAlgorithm.ToUpperInvariant())
            {
                case "AES":
                    return Aes.Create();
                default:
                    throw new SecurityException($"Unsupported symmetric algorithm {symmetricAlgorithm}");
            }
        }

        /// <summary>
        /// Creates a hash algorithm from a <see cref="HashAlgorithmName"/>.
        /// </summary>
        /// <param name="hashAlgorithm">The algorithm name.</param>
        /// <returns>A new algorithm instance the caller disposes.</returns>
        public static HashAlgorithm CreateHashAlgorithm(this HashAlgorithmName hashAlgorithm)
            => CreateHashAlgorithm(hashAlgorithm.Name!);

        /// <summary>
        /// Creates a hash algorithm by name.
        /// </summary>
        /// <param name="hashAlgorithm">The algorithm name, compared case insensitively.</param>
        /// <returns>A new algorithm instance the caller disposes.</returns>
        /// <remarks>
        /// The analyzer that reports SHA-1 and MD5 as weak is suppressed here, with the
        /// reason being that this member exists to name an algorithm a caller has
        /// already chosen, usually to read a legacy container. Nothing in this package
        /// selects either for a new cryptographic operation; use
        /// <see cref="AeadCipher"/> or a named modern primitive instead.
        /// </remarks>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="hashAlgorithm"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// The name is not one this package creates.
        /// </exception>
        [SuppressMessage("Security", "SCS0006:Weak hashing function.")]
        public static HashAlgorithm CreateHashAlgorithm(this string hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(hashAlgorithm);

            switch (hashAlgorithm.ToUpperInvariant())
            {
                case "SHA1":
                    return SHA1.Create();

                case "SHA256":
                    return SHA256.Create();

                case "SHA384":
                    return SHA384.Create();

                case "SHA512":
                    return SHA512.Create();

                case "MD5":
                    return MD5.Create();
                default:
                    throw new CryptographicException("Unsupported hash algorithm");
            }
        }

        /// <summary>
        /// Creates a keyed hash algorithm by name.
        /// </summary>
        /// <param name="keyedHashAlgorithm">The algorithm name, compared case insensitively.</param>
        /// <returns>A new algorithm instance the caller disposes.</returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="keyedHashAlgorithm"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="SecurityException">
        /// The name is not one this package creates.
        /// </exception>
        public static KeyedHashAlgorithm CreateKeyedHashAlgorithm(string keyedHashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(keyedHashAlgorithm);

            switch (keyedHashAlgorithm.ToUpperInvariant())
            {
                case "HMACMD5":
                    return new HMACMD5();
                case "HMACSHA1":
                    return new HMACSHA1();
                case "HMACSHA256":
                    return new HMACSHA256();
                case "HMACSHA384":
                    return new HMACSHA384();
                case "HMACSHA512":
                    return new HMACSHA512();

                default:
                    throw new SecurityException($"Unable to create keyed algorithm {keyedHashAlgorithm}");
            }
        }

        /// <summary>
        /// Compares two byte lists in a way that does not exit early on the first
        /// difference.
        /// </summary>
        /// <param name="left">The left list.</param>
        /// <param name="right">The right list.</param>
        /// <returns><see langword="true"/> when the lists are equal.</returns>
        /// <remarks>
        /// <para>
        /// The loop runs over the whole of <paramref name="left"/>, accumulating
        /// differences rather than returning, so the time taken does not depend on where
        /// the first difference is. The lengths are folded into the same accumulator,
        /// so a length difference is not a fast path either.
        /// </para>
        /// <para>
        /// It requires <paramref name="right"/> to be at least as long as
        /// <paramref name="left"/> and throws otherwise. The span and list extension
        /// methods on <see cref="EncryptionExtensions"/> take the shorter of the two and
        /// do not have that requirement; prefer those when the lengths may differ.
        /// </para>
        /// </remarks>
        public static bool SlowEquals(IList<byte> left, IList<byte> right)
        {
            uint diff = (uint)left.Count ^ (uint)right.Count;
            for (int i = 0; i < left.Count; i++)
            {
                diff |= (uint)(left[i] ^ right[i]);
            }

            return diff == 0;
        }

        /// <summary>
        /// Compares two spans in a way that does not exit early on the first difference.
        /// </summary>
        /// <param name="left">The left span.</param>
        /// <param name="right">The right span.</param>
        /// <returns><see langword="true"/> when the spans are equal.</returns>
        /// <remarks>
        /// The loop runs over the whole of <paramref name="left"/>, so it requires
        /// <paramref name="right"/> to be at least as long. The extension method on
        /// <see cref="EncryptionExtensions"/> takes the shorter of the two instead.
        /// </remarks>
        public static bool SlowEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            uint diff = (uint)left.Length ^ (uint)right.Length;
            for (int i = 0; i < left.Length; i++)
            {
                diff |= (uint)(left[i] ^ right[i]);
            }

            return diff == 0;
        }

        /// <summary>
        /// Allocates an output buffer large enough to hold the input padded up to a
        /// block boundary.
        /// </summary>
        /// <param name="inputBuffer">The input whose length sets the allocation.</param>
        /// <param name="blockSize">The block size in bits.</param>
        /// <returns>A zeroed array of the padded length.</returns>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="inputBuffer"/> is <see langword="null"/>.
        /// </exception>
        public static byte[] CreateOutputBuffer(byte[] inputBuffer, int blockSize)
        {
            ArgumentNullException.ThrowIfNull(inputBuffer);

            var l = inputBuffer.Length;
            var actualBlockSize = blockSize / 8;
            var pad = l % actualBlockSize;
            if (pad != 0)
            {
                return new byte[l + (actualBlockSize - pad)];
            }

            return new byte[l];
        }

        /// <summary>
        /// Encodes the contents of a <see cref="SecureString"/>.
        /// </summary>
        /// <param name="secureString">The secure string to encode.</param>
        /// <param name="encoding">
        /// The encoding to use, or <see langword="null"/> for <see cref="DefaultEncoding"/>.
        /// </param>
        /// <returns>The encoded bytes.</returns>
        /// <remarks>
        /// The intermediate unmanaged buffer and character array are both cleared before
        /// this member returns. The returned array is ordinary managed memory and the
        /// caller is the one who has to clear it.
        /// </remarks>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="secureString"/> is <see langword="null"/>.
        /// </exception>
        public static byte[] ToBytes(this SecureString secureString, Encoding? encoding = null)
        {
            ArgumentNullException.ThrowIfNull(secureString);

            var bstr = IntPtr.Zero;
            var charArray = new char[secureString.Length];
            encoding = encoding ?? DefaultEncoding;

            try
            {
                bstr = Marshal.SecureStringToBSTR(secureString);
                Marshal.Copy(bstr, charArray, 0, charArray.Length);

                var bytes = encoding.GetBytes(charArray);
                return bytes;
            }
            finally
            {
                if (charArray.Length > 0)
                    Array.Clear(charArray, 0, charArray.Length);

                Marshal.ZeroFreeBSTR(bstr);
            }
        }
    }
}
